import { Component } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { AuthService } from '../../core/auth.service';
import { NgIf } from '@angular/common';
import { Router } from '@angular/router';

@Component({
  selector: 'app-login',
  templateUrl: './login.component.html',
  styleUrls: ['./login.component.css'],
  standalone: true,
  imports: [FormsModule, NgIf]
})
export class LoginComponent {
  email = '';

  password = '';

  errorMessage = ''; // Add this line


  constructor(private authService: AuthService, private router: Router) { }

  onSubmit() {
    this.errorMessage = ''; // Reset error message
    if (this.email && this.password) {
      this.authService.login(this.email, this.password).subscribe({
        next: (res) => {
          localStorage.setItem('actorId', res.actorId);
          localStorage.setItem('token', res.token);
          this.router.navigate(['/home']);
        },

        error: (err) => {
          // Display different messages based on status code
          if (err.status === 401) {
            this.errorMessage = 'Invalid email or password. Please try again.';
          } else if (err.status === 403) {
            this.errorMessage = 'Your account is not authorized to access this application.';
          } else if (err.status === 500) {
            this.errorMessage = 'Server error. Please try again later.';
          } else if (err.status === 503) {
            this.errorMessage = 'Service is temporarily unavailable. Please try again later.';
          } else if (err.status === 0) {
            this.errorMessage = 'Unable to connect to the server. Please check your network.';
          } else {
            this.errorMessage = 'An unexpected error occurred. Please try again.';
          }
        }
      });
    }
  }

  goToRegister() {
    this.router.navigate(['/register']);
  }
}







