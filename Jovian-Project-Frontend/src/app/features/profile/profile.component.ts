import { Component } from '@angular/core';
import { PageUnderConstructionComponent } from '../../layout/page-under-construction/page-under-construction.component';
import { SidebarHomeComponent } from '../../layout/sidebar-home/sidebar-home.component';

@Component({
  selector: 'app-profile',
  imports: [PageUnderConstructionComponent,SidebarHomeComponent],
  templateUrl: './profile.component.html',
  styleUrl: './profile.component.css'
})
export class ProfileComponent {

}
