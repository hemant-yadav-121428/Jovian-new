import { Component, EventEmitter, Output } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { CommonModule } from '@angular/common';
import { NewAnalysisService } from '../../core/new-analysis.service';
import { ToastComponent } from '../../shared/components/toast/toast.component';
import { Router } from '@angular/router';
import { RefreshService } from '../../shared/service/refresh.service';
import { firstValueFrom } from 'rxjs';

@Component({
  selector: 'app-new-analysis-modal',
  standalone: true,
  imports: [CommonModule, FormsModule, ToastComponent],
  templateUrl: './new-analysis-modal.component.html',
  styleUrls: ['./new-analysis-modal.component.css'],
  providers: [NewAnalysisService]
})
export class NewAnalysisModalComponent {
  @Output() close = new EventEmitter<void>();

  tab: 'url' | 'local' = 'url';
  repoUrl: string | null = null;
  sastRepoUrl: string | null = null;
  accessToken: string | null = null;
  sastAccessToken: string | null = null;
  useSameRepoForSAST = true;
  useSameZipForSAST = true;

  // local ZIP for SAST/TM (optional)
  selectedFile: File | null = null;
  sastSelectedFile: File | null = null;

  // SCA file pass-through
  scaFile: File | null = null;

  isLoading = false;
  error: string | null = null;
  message: string | null = null;
  type: string | null = null;

  actorId = localStorage.getItem('actorId') || '';

  isThreatModling = false;
  isSAST = false;
  isDAST = false;
  isSCA = false;

  dastUrl: string | null = null;
  scan_type: string[] = [];

  constructor(
    private analysisService: NewAnalysisService,
    private router: Router,
    private refreshService: RefreshService
  ) { }

  toggleType(type: string) {
    switch (type) {
      case 'threat_modeling':
        this.isThreatModling = !this.isThreatModling;
        if (!this.isThreatModling) {
          this.useSameRepoForSAST = true;
          this.sastRepoUrl = null;
          this.sastAccessToken = null;
          this.useSameZipForSAST = true;
          this.sastSelectedFile = null;
        }
        break;
      case 'sast':
        this.isSAST = !this.isSAST;
        if (!this.isSAST) {
          this.sastRepoUrl = null;
          this.useSameRepoForSAST = true;
          this.sastAccessToken = null;
          this.useSameZipForSAST = true;
          this.sastSelectedFile = null;
        }
        break;
      case 'dast':
        this.isDAST = !this.isDAST;
        break;
      case 'sca':
        this.isSCA = !this.isSCA;
        if (!this.isSCA) this.scaFile = null;
        break;
    }
    this.updateScanType();
  }

  updateScanType() {
    this.scan_type = [];
    if (this.isThreatModling) this.scan_type.push('threat_modeling');
    if (this.isSAST) this.scan_type.push('sast');
    if (this.isDAST) this.scan_type.push('dast');
    if (this.isSCA) this.scan_type.push('sca');
  }

  async startAnalysis() {
    this.updateScanType();
    if (this.isLoading) {
      this.showPopup('Analysis is already ongoing. Please wait.');
      return;
    }

    this.isLoading = true;
    this.error = null;

    const primaryRepoUrl = this.tab === 'url' ? this.normalizeInput(this.repoUrl) : null;
    const effectiveSastRepoUrl = this.tab === 'url' ? this.resolveSastRepoUrl(primaryRepoUrl) : null;

    if (this.scan_type.length === 0) {
      this.handleError('Please select at least one type of analysis.');
      return;
    }

    // --- Validation per scan type ---
    if (this.isDAST && (!this.dastUrl || this.dastUrl.trim() === '')) {
      this.handleError('Please provide a Website URL for DAST.');
      return;
    }

    if ((this.isSAST || this.isThreatModling) && this.tab === 'url') {
      if (this.isThreatModling && !primaryRepoUrl) {
        this.handleError('Repository URL is required for Threat Modeling.');
        return;
      }
      if (this.isSAST && !effectiveSastRepoUrl) {
        const message = this.isThreatModling
          ? 'Please provide a repository URL for SAST.'
          : 'Repository URL is required for SAST.';
        this.handleError(message);
        return;
      }
    }

    if (this.tab === 'local') {
      if (this.isThreatModling && !this.selectedFile) {
        this.handleError('Please upload a ZIP file for Threat Modeling.');
        return;
      }
      if (this.isSAST) {
        const hasSharedZip = !!this.selectedFile;
        if (!this.isThreatModling && !hasSharedZip) {
          this.handleError('Please upload a ZIP file for SAST.');
          return;
        }
        if (this.isThreatModling && !this.useSameZipForSAST && !this.sastSelectedFile) {
          this.handleError('Please upload a ZIP file for SAST.');
          return;
        }
      }
    }

    if (this.isSCA && !this.scaFile) {
      this.handleError('Please upload a dependency file for SCA.');
      return;
    }

    try {
      // Use FormData to pass files as-is
      const formData = new FormData();
      formData.append('actor_id', this.actorId);
      formData.append('scan_type', JSON.stringify(this.scan_type));

      if (this.isDAST && this.dastUrl) formData.append('dast_url', this.dastUrl);
      if ((this.isSAST || this.isThreatModling) && primaryRepoUrl) {
        formData.append('repo_URL', primaryRepoUrl);
      }
      if (this.isSAST && effectiveSastRepoUrl) {
        formData.append('sast_repo_URL', effectiveSastRepoUrl);
      }

      // local ZIP for SAST/TM (optional) — keep same field name 'file' as before
      if (this.tab === 'local' && this.selectedFile) {
        if (!this.selectedFile.name.endsWith('.zip')) {
          this.handleError('Please upload a valid ZIP file.');
          return;
        }
        formData.append('file', this.selectedFile);
      }
      if (
        this.tab === 'local' &&
        this.sastSelectedFile &&
        this.isThreatModling &&
        this.isSAST &&
        !this.useSameZipForSAST
      ) {
        if (!this.sastSelectedFile.name.endsWith('.zip')) {
          this.handleError('Please upload a valid ZIP file for SAST.');
          return;
        }
        formData.append('sast_file', this.sastSelectedFile);
      }

      // SCA file pass-through
      if (this.isSCA && this.scaFile) {
        formData.append('sca_file', this.scaFile);
      }

      if (this.accessToken) {
        formData.append('access_token', this.accessToken);
      }
      if (this.sastAccessToken) {
        formData.append('sast_access_token', this.sastAccessToken);
      }
      console.log('FormData entries:');
      console.log(formData);

      await firstValueFrom(this.analysisService.analyzeScan(formData));
      this.type = 'success';
      this.message = 'Analysis Completed.';
      await this.handleSuccess();
    } catch (error: any) {
      this.message = 'Analysis Failed.';
      this.type = 'error';
      this.error = error?.message || 'Unexpected error occurred.';
      console.error(error);
    } finally {
      this.isLoading = false;
    }
  }

  private async handleSuccess() {
    await this.router.navigateByUrl('/home', { skipLocationChange: true });
    this.refreshService.triggerRefresh();
    this.close.emit();

    setTimeout(() => {
      this.message = null;
      this.type = null;
    }, 3000);
  }

  private handleError(message: string) {
    this.error = message;
    this.isLoading = false;
  }

  onFileSelected(event: Event) {
    const input = event.target as HTMLInputElement;
    if (input.files && input.files.length > 0) {
      this.selectedFile = input.files[0];
    }
  }

  onSASTZipSelected(event: Event) {
    const input = event.target as HTMLInputElement;
    if (input.files && input.files.length > 0) {
      this.sastSelectedFile = input.files[0];
    }
  }

  onSCAFileSelected(event: Event) {
    const input = event.target as HTMLInputElement;
    if (input.files && input.files.length > 0) {
      this.scaFile = input.files[0]; // ✅ keep the raw file; no text conversion
    }
  }

  onUseSameRepoToggle() {
    if (this.useSameRepoForSAST) {
      this.sastRepoUrl = null;
      this.sastAccessToken = null;
    }
  }

  onUseSameZipToggle() {
    if (this.useSameZipForSAST) {
      this.sastSelectedFile = null;
    }
  }

  private normalizeInput(value: string | null): string | null {
    if (!value) {
      return null;
    }
    const trimmed = value.trim();
    return trimmed.length ? trimmed : null;
  }

  private resolveSastRepoUrl(primaryRepoUrl: string | null): string | null {
    if (!this.isSAST) {
      return null;
    }
    if (this.isThreatModling && !this.useSameRepoForSAST) {
      return this.normalizeInput(this.sastRepoUrl);
    }
    return primaryRepoUrl ?? this.normalizeInput(this.sastRepoUrl);
  }

  showPopup(message: string) {
    alert(message);
  }
}
