import { Component } from '@angular/core';
import { Router } from '@angular/router';
import { NgIf, NgFor, TitleCasePipe } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { InfoService } from '../../core/info.service';

@Component({
  selector: 'app-header',
  standalone: true,
  imports: [NgIf, NgFor, FormsModule, TitleCasePipe],
  templateUrl: './header.component.html',
  styleUrl: './header.component.css'
})
export class HeaderComponent {
  searchTerm = '';
  searchResults: any[] = [];
  allRepos: any[] = [];
  searching = false;
  dropdownOpen = false;

  constructor(private router: Router, private infoService: InfoService) {}

  onFocus() {
    const actorId = localStorage.getItem('actorId');
    if (actorId && this.allRepos.length === 0) {
      this.searching = true;
      this.infoService.getInfoByActor(actorId)
        .subscribe({
          next: (data) => {
            // Only keep repos with status 'completed'
            this.allRepos = (data.data || []).filter((info: any) => info.status?.toLowerCase() == 'completed');
            this.searchResults = this.allRepos;
            this.searching = false;
            this.dropdownOpen = true;
          },
          error: () => {
            this.allRepos = [];
            this.searchResults = [];
            this.searching = false;
            this.dropdownOpen = true;
          }
        });
    } else {
      this.searchResults = this.allRepos;
      this.dropdownOpen = true;
    }
  }

  onBlur() {
    // Delay to allow click event on dropdown items
    setTimeout(() => {
      this.dropdownOpen = false;
    }, 200);
  }

  onInput() {
    if (this.searchTerm.trim() === '') {
      this.searchResults = this.allRepos;
    } else {
      this.searchResults = this.allRepos.filter((info: any) =>
        (info.name && info.name.toLowerCase().includes(this.searchTerm.toLowerCase())) ||
        (info.repo_name && info.repo_name.toLowerCase().includes(this.searchTerm.toLowerCase()))
      );
    }
  }

  onSearch() {
    // Optional: You can keep this empty or use it for enter key
    return false;
  }

  goToProfile() {
    this.router.navigate(['/profile']);
  }
  goToHome() {
    this.router.navigate(['/home']);
  }

  goToReport(info: any) {
    localStorage.setItem('currentProjectId', info.id);
    this.searchResults = [];
    this.searchTerm = '';
    this.dropdownOpen = false;
    this.router.navigate(['/', info.id, 'report']).then(() => {
      window.location.reload();
    });
  }
}
