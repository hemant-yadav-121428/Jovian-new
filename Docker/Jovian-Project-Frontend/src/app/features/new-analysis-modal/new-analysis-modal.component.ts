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
  isSCA = false;
  scan_type: string[] = [];

  constructor(
    private analysisService: NewAnalysisService,
    private router: Router,
    private refreshService: RefreshService
  ) { }

  updateScanType() {
    this.scan_type = [];
    if (this.isThreatModling) this.scan_type.push('threat_modeling');
    if (this.isSAST) this.scan_type.push('sast');
    // if (this.isSCA) this.scan_type.push('sca');
  }

  async startAnalysis() {
    this.updateScanType(); // Always update scan_type before starting
    if (this.isLoading) {
      this.showPopup('Analysis is already ongoing. Please wait.');
      return;
    }

    this.isLoading = true;
    this.error = null;

    if (!this.isThreatModling && !this.isSAST) {
      this.handleError('Please select at least one type of analysis.');
      return;
    }

    try {
      if (this.tab === 'url') {
        if (!this.repoUrl || this.repoUrl.trim() === '') {
          this.handleError('Repository URL cannot be empty.');
          return;
        }

        const payload = { repo_URL: this.repoUrl, actor_id: this.actorId, scan_type: this.scan_type };
        await this.handleAnalysis(payload, 'url');

      } else if (this.tab === 'local' && this.selectedFile) {
        if (!this.selectedFile.name.endsWith('.zip')) {
          this.handleError('Please upload a valid ZIP file.');
          return;
        }

        const payload = { file: this.selectedFile, actor_id: this.actorId, scan_type: this.scan_type };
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
    const tasks = [];

    if (this.isThreatModling) {
      const threatMethod = sourceType === 'url'
        ? this.analysisService.analyzeThreatmodlingByRepoURL(payload)
        : this.analysisService.analyzeThreatmodlingByRepoZip(payload);

      tasks.push(firstValueFrom(threatMethod).then(() => {
        this.message = 'Threat Modeling Analysis Completed.';
      }).catch(err => {
        throw new Error(`Threat Modeling Analysis Failed: ${err.status} - ${err.statusText}`);
      }));
    }

    if (this.isSAST) {
      const sastMethod = sourceType === 'url'
        ? this.analysisService.analyzeSASTByRepoURL(payload)
        : this.analysisService.analyzeSASTByRepoZip(payload);

      tasks.push(firstValueFrom(sastMethod).then(() => {
        this.message = 'SAST Analysis Completed.';
      }).catch(err => {
        throw new Error(`SAST Analysis Failed: ${err.status} - ${err.statusText}`);
      }));
    }

    try {
      await Promise.all(tasks);
      this.type = 'success';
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

  showPopup(message: string) {
    alert(message); // Temporary placeholder for better toast/notification
  }
}
