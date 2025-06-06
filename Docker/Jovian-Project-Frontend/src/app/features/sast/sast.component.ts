import { Component } from '@angular/core';
import { PageUnderConstructionComponent } from '../../layout/page-under-construction/page-under-construction.component';
import { SidebarProjectComponent } from '../../layout/sidebar-project/sidebar-project.component';

@Component({
  selector: 'app-sast',
  imports: [PageUnderConstructionComponent,SidebarProjectComponent],
  templateUrl: './sast.component.html',
  styleUrl: './sast.component.css'
})
export class SASTComponent {

}
