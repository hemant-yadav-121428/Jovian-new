import { Component } from '@angular/core';
import { MatListModule } from '@angular/material/list';
import { Router } from '@angular/router'; // Import Router for navigation
// import { RouterLink, RouterLinkActive } from '@angular/router';
import { NgClass, NgIf } from '@angular/common';
import { NewAnalysisModalComponent } from '../../features/new-analysis-modal/new-analysis-modal.component';

@Component({
  selector: 'app-sidebar-home',
  standalone: true,
  // imports: [MatListModule, RouterLink, NgIf, NgClass,NewAnalysisModalComponent],
  imports: [MatListModule, NgIf, NgClass,NewAnalysisModalComponent],
  templateUrl: './sidebar-home.component.html',
  styleUrl: './sidebar-home.component.css'
})
export class SidebarHomeComponent {
  collapsed = false;
  showNewAnalysisModal = false; // Add this line

  constructor(private router: Router) {} // Inject Router

  toggleSidebar() {
    this.collapsed = !this.collapsed;
  }

  logout() {
    localStorage.clear(); // Clear all stored data
    this.router.navigate(['/login']); // Redirect to the login page
  }

  openNewAnalysisModal() { // Add this method
    if (!this.showNewAnalysisModal) {
        this.showNewAnalysisModal = true;
    }
}

closeNewAnalysisModal() {
    this.showNewAnalysisModal = false;
}
}
