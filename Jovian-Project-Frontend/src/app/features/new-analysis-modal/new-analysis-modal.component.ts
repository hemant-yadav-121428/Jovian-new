import { Component, EventEmitter, Output } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { CommonModule } from '@angular/common';
import { NewAnalysisService } from '../../core/new-analysis.service';

@Component({
  selector: 'app-new-analysis-modal',
  standalone: true,
  imports: [CommonModule, FormsModule],
  templateUrl: './new-analysis-modal.component.html',
  styleUrls: ['./new-analysis-modal.component.css'],
  providers: [NewAnalysisService]
})
export class NewAnalysisModalComponent {
  @Output() close = new EventEmitter<void>();

  tab: 'url' | 'local' = 'url'; // Toggle between URL and ZIP file upload
  repoUrl = '';
  selectedFile: File | null = null; // Holds the uploaded ZIP file
  isLoading = false;
  error: string | null = null;

  constructor(private analysisService: NewAnalysisService) {}

  startAnalysis() {
    if (this.isLoading) {
      this.showPopup('Analysis is already ongoing. Please wait.');
      return;
    }

    this.isLoading = true;
    this.error = null;

    if (this.tab === 'url') {
      // Analyze by repository URL
      const payload = { repo_URL: this.repoUrl };
      this.analysisService.analyzeByRepoURL(payload).subscribe({
        next: () => {
          this.isLoading = false;
          setTimeout(() => {
            this.close.emit(); // Automatically close the modal after 4 seconds
          }, 4000);
        },
        error: (err) => {
          this.isLoading = false;
          this.error = `Failed to start analysis by URL: ${err.status} - ${err.statusText}`;
        }
      });
    } else if (this.tab === 'local' && this.selectedFile) {
      // Analyze by uploaded ZIP file
      this.analysisService.analyzeByRepoZip(this.selectedFile).subscribe({
        next: () => {
          this.isLoading = false;
          setTimeout(() => {
            this.close.emit(); // Automatically close the modal after 4 seconds
          }, 4000);
        },
        error: (err) => {
          this.isLoading = false;
          this.error = `Failed to start analysis by ZIP file: ${err.status} - ${err.statusText}`;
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
