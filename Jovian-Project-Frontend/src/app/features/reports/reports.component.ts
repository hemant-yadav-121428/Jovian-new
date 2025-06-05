import { Component } from '@angular/core';
import { PageUnderConstructionComponent } from '../../layout/page-under-construction/page-under-construction.component';
import { SidebarProjectComponent } from '../../layout/sidebar-project/sidebar-project.component';

@Component({
  selector: 'app-reports',
  imports: [PageUnderConstructionComponent,SidebarProjectComponent],
  templateUrl: './reports.component.html',
  styleUrl: './reports.component.css'
})
export class ReportsComponent {

}
