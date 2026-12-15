import { Component, OnInit } from '@angular/core';
import { ActivatedRoute } from '@angular/router';
import { MatListModule } from '@angular/material/list';
import { Router, RouterLink, RouterLinkActive } from '@angular/router';
import { NgClass, NgIf } from '@angular/common';

@Component({
  selector: 'app-sidebar-project',
  standalone: true,
  imports: [MatListModule, RouterLink, RouterLinkActive, NgIf, NgClass],
  templateUrl: './sidebar-project.component.html',
  styleUrl: './sidebar-project.component.css'
})
export class SidebarProjectComponent implements OnInit {
  collapsed = false;
  sastId: string | null = null;
  dastId: string | null = null;
  threatModelingId: string | null = null;
  scaId: string | null = null;

  constructor(private router: Router) { }

  ngOnInit() {
    this.sastId = localStorage.getItem('currentSASTId');
    this.dastId = localStorage.getItem('currentDASTId');
    this.threatModelingId = localStorage.getItem('currentThreatModelingId');
    this.scaId = localStorage.getItem('currentSCAId');
  }

  toggleSidebar() {
    this.collapsed = !this.collapsed;
  }

  logout() {
    localStorage.clear(); // Clear all stored data
    this.router.navigate(['/login']); // Redirect to the login page
  }
}
