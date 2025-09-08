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

  // local ZIP for SAST/TM (optional)
  selectedFile: File | null = null;

  // SCA file pass-through
  scaFile: File | null = null;

  accessToken: string | null = null;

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
        break;
      case 'sast':
        this.isSAST = !this.isSAST;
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
      if (!this.repoUrl || this.repoUrl.trim() === '') {
        this.handleError('Repository URL is required for SAST or Threat Modeling.');
        return;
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
      if ((this.isSAST || this.isThreatModling) && this.repoUrl) formData.append('repo_URL', this.repoUrl);

      // local ZIP for SAST/TM (optional) — keep same field name 'file' as before
      if (this.tab === 'local' && this.selectedFile) {
        if (!this.selectedFile.name.endsWith('.zip')) {
          this.handleError('Please upload a valid ZIP file.');
          return;
        }
        formData.append('file', this.selectedFile);
      }

      // SCA file pass-through
      if (this.isSCA && this.scaFile) {
        formData.append('sca_file', this.scaFile);
      }

      if (this.accessToken) {
        formData.append('access_token', this.accessToken);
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

  onSCAFileSelected(event: Event) {
    const input = event.target as HTMLInputElement;
    if (input.files && input.files.length > 0) {
      this.scaFile = input.files[0]; // ✅ keep the raw file; no text conversion
    }
  }

  showPopup(message: string) {
    alert(message);
  }
}
