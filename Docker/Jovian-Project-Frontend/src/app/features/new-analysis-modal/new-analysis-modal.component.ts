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
  selectedFile: File | null = null;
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
  scaTextContent: string | null = null;
  myInputValue = "Choose File: eg package.json, pom.xml";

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
        if (!this.isSCA) this.scaTextContent = null;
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

    if (this.isDAST && (!this.dastUrl || this.dastUrl.trim() === '')) {
      this.handleError('Please provide a Website URL for DAST.');
      return;
    }

    try {
      let payload: any = {
        actor_id: this.actorId,
        scan_type: this.scan_type
      };

      if (this.isDAST) {
        payload.dast_url = this.dastUrl;
      }

      if (this.isSCA && this.scaTextContent) {
        payload.sca_content = this.scaTextContent;
      }

      // ✅ Modified this block to only require repo URL if needed
      if (this.tab === 'url') {
        const requiresRepo = this.scan_type.some(type => type !== 'dast');
        if (requiresRepo && (!this.repoUrl || this.repoUrl.trim() === '')) {
          this.handleError('Repository URL cannot be empty for selected scan types.');
          return;
        }
        if (this.repoUrl && this.repoUrl.trim() !== '') {
          payload.repo_URL = this.repoUrl;
        }

        await this.handleAnalysis(payload, 'url');
      } else if (this.tab === 'local' && this.selectedFile) {
        if (!this.selectedFile.name.endsWith('.zip')) {
          this.handleError('Please upload a valid ZIP file.');
          return;
        }
        payload.file = this.selectedFile;

        await this.handleAnalysis(payload, 'local');
      } else {
        this.handleError('Please provide a valid input.');
      }
    } catch (error) {
      this.handleError('An unexpected error occurred.');
      console.error(error);
    } finally {
      this.isLoading = false;
    }
  }

  private async handleAnalysis(payload: any, sourceType: 'url' | 'local') {
    try {
      await firstValueFrom(this.analysisService.analyzeScan(payload));
      this.type = 'success';
      this.message = 'Analysis Completed.';
      await this.handleSuccess();
    } catch (error: any) {
      this.message = 'Analysis Failed.';
      this.type = 'error';
      this.error = error.message;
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
      const file = input.files[0];
      const reader = new FileReader();
      reader.onload = () => {
        this.scaTextContent = reader.result as string;
      };
      reader.readAsText(file);
    }
  }

  onSCAInputChange(event: Event) {
    const input = event.target as HTMLInputElement;
    this.scaTextContent = input.value;
  }

  showPopup(message: string) {
    alert(message);
  }
}
