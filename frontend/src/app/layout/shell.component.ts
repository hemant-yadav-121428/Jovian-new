import { Component } from '@angular/core';
import { RouterOutlet, Router, ActivatedRoute, NavigationEnd } from '@angular/router';
import { HeaderComponent } from './header/header.component';
import { SidebarProjectComponent } from './sidebar-project/sidebar-project.component';
import {SidebarHomeComponent} from './sidebar-home/sidebar-home.component'
import { filter } from 'rxjs/operators';
import { NgIf } from '@angular/common';

@Component({
  selector: 'app-shell',
  standalone: true,
  imports: [RouterOutlet, HeaderComponent,SidebarHomeComponent, SidebarProjectComponent,NgIf],
  template: `
    <app-header></app-header>
    <div class="flex">
      <ng-container *ngIf="sidebarType === 'detail'; else mainSidebar">
        <app-sidebar-project></app-sidebar-project>
      </ng-container>
      <ng-template #mainSidebar>
        <app-sidebar-home></app-sidebar-home>
      </ng-template>
      <div class="flex-1">
        <router-outlet></router-outlet>
      </div>
    </div>
  `
})
export class ShellComponent {
  sidebarType: 'main' | 'detail' = 'main';

  constructor(private router: Router, private route: ActivatedRoute) {
    this.router.events
      .pipe(filter(event => event instanceof NavigationEnd))
      .subscribe(() => {
        const childRoute = this.getChildRoute(this.route);
        this.sidebarType = childRoute.snapshot.data['sidebar'] || 'main';
      });
  }

  private getChildRoute(route: ActivatedRoute): ActivatedRoute {
    while (route.firstChild) {
      route = route.firstChild;
    }
    return route;
  }
}
