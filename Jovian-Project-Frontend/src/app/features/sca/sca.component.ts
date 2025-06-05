import { Component } from '@angular/core';
import { PageUnderConstructionComponent } from '../../layout/page-under-construction/page-under-construction.component';
import { SidebarProjectComponent } from '../../layout/sidebar-project/sidebar-project.component';

@Component({
  selector: 'app-sca',
  imports: [PageUnderConstructionComponent,SidebarProjectComponent],
  templateUrl: './sca.component.html',
  styleUrl: './sca.component.css'
})
export class SCAComponent {

}
