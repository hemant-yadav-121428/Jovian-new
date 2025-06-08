import { NgClass } from '@angular/common';
import { Component } from '@angular/core';
import { RouterOutlet } from '@angular/router';
import { Router } from '@angular/router';

@Component({
  selector: 'app-root',
  imports: [RouterOutlet, NgClass],
  templateUrl: './app.component.html',
  styleUrl: './app.component.css'
})
export class AppComponent {
  title = 'Jovian-Project-Frontend';
  constructor(private router: Router) { }
  
  needsPadding(): boolean {
    return !['/login', '/register', '/'].includes(this.router.url);
  }
}
