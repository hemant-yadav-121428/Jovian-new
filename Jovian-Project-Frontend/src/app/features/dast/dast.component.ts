import { Component } from '@angular/core';
import { PageUnderConstructionComponent } from '../../layout/page-under-construction/page-under-construction.component';
import { SidebarProjectComponent } from '../../layout/sidebar-project/sidebar-project.component';

@Component({
  selector: 'app-dast',
  imports: [PageUnderConstructionComponent,SidebarProjectComponent],
  templateUrl: './dast.component.html',
  styleUrl: './dast.component.css'
})
export class DASTComponent {

}
