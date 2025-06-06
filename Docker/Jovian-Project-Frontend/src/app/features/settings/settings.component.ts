import { Component } from '@angular/core';
import { PageUnderConstructionComponent } from '../../layout/page-under-construction/page-under-construction.component';
import { SidebarHomeComponent } from '../../layout/sidebar-home/sidebar-home.component';

@Component({
  selector: 'app-settings',
  imports: [PageUnderConstructionComponent,SidebarHomeComponent],
  templateUrl: './settings.component.html',
  styleUrl: './settings.component.css'
})
export class SettingsComponent {

}
