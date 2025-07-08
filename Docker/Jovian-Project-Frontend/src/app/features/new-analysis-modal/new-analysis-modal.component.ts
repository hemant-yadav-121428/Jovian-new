import { Component, EventEmitter, Output } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { CommonModule } from '@angular/common';
import { NewAnalysisService } from '../../core/new-analysis.service';
import { ToastComponent } from '../../shared/components/toast/toast.component';
import { Router } from '@angular/router'; // Import Router
import { RefreshService } from '../../shared/service/refresh.service';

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

  constructor(
    private analysisService: NewAnalysisService,
    private router: Router,
    private refreshService: RefreshService
  ) { }

  startAnalysis() {
    if (this.isLoading) {
      this.showPopup('Analysis is already ongoing. Please wait.');
      return;
    }

    this.isLoading = true;
    this.error = null;

    if (!this.isThreatModling && !this.isSAST) {
      this.isLoading = false;
      this.error = 'Please select only one type of analysis.';
      return;
    }

    if (this.tab === 'url') {
      if (!this.repoUrl || this.repoUrl.trim() === '') {
        this.isLoading = false;
        this.error = 'Repository URL cannot be empty.';
        return;
      }
      // Analyze by repository URL
      const payload = { repo_URL: this.repoUrl, actor_id: this.actorId };

      if (this.isThreatModling) {

        this.analysisService.analyzeThreatmodlingByRepoURL(payload).subscribe({
          next: () => {
            this.message = 'Analysis Completed.';
            this.type = 'success'
            setTimeout(() => {
              this.message = null;
              this.type = null;
              this.close.emit();
            }, 3000);
            this.router.navigateByUrl('/home', { skipLocationChange: true }).then(() => {
              this.refreshService.triggerRefresh();
              this.close.emit();
            });
            this.isLoading = false;
          },
          error: (err) => {
            this.message = 'Analysis Failed.';
            this.type = 'error'
            this.isLoading = false;
            this.error = `Failed to start analysis by URL: ${err.status} - ${err.statusText}`;
            setTimeout(() => {
              this.message = null;
              this.type = null;
            }, 3000);
          }
        });
      } else if (this.isSAST) {
        this.analysisService.analyzeSASTByRepoURL(payload).subscribe({
          next: () => {
            this.message = 'Analysis Completed.';
            this.type = 'success'
            setTimeout(() => {
              this.message = null;
              this.type = null;
              this.close.emit();
            }, 3000);
            this.router.navigateByUrl('/home', { skipLocationChange: true }).then(() => {
              this.refreshService.triggerRefresh();
              this.close.emit();
            });
            this.isLoading = false;
          },
          error: (err) => {
            this.message = 'Analysis Failed.';
            this.type = 'error'
            this.isLoading = false;
            this.error = `Failed to start analysis by URL: ${err.status} - ${err.statusText}`;
            setTimeout(() => {
              this.message = null;
              this.type = null;
            }, 3000);
          }
        });
      }
    } else if (this.tab === 'local' && this.selectedFile) {
      if (!this.selectedFile.name.endsWith('.zip')) {
        this.isLoading = false;
        this.error = 'Please upload a valid ZIP file.';
        return;
      }
      // Analyze by uploaded ZIP file
      const payload = { file: this.selectedFile, actor_id: this.actorId };
      this.analysisService.analyzeThreatmodlingByRepoZip(payload).subscribe({
        next: () => {
          this.message = 'Analysis Completed.';
          this.type = 'success'
          this.isLoading = false;
          setTimeout(() => {
            this.message = null;
            this.type = null;
            this.close.emit();
          }, 3000);
          this.router.navigateByUrl('/home', { skipLocationChange: true }).then(() => {
            this.refreshService.triggerRefresh();
            this.close.emit();
          });
        },
        error: (err) => {
          this.message = 'Analysis Failed.';
          this.type = 'error'
          this.isLoading = false;
          this.error = `Failed to start analysis by ZIP file: ${err.status} - ${err.statusText}`;
          setTimeout(() => {
            this.message = null;
            this.type = null;
          }, 3000);
        }
      });
    } else {
      this.isLoading = false;
      this.error = 'Please provide a valid input';
    }
  }

  onFileSelected(event: Event) {
    const input = event.target as HTMLInputElement;
    if (input.files && input.files.length > 0) {
      this.selectedFile = input.files[0];
    }
  }

  showPopup(message: string) {
    alert(message); // Simple popup for demonstration purposes
  }
}
