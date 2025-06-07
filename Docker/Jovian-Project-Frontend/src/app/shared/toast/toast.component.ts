import { NgIf } from '@angular/common';
import { Component, Input, OnChanges } from '@angular/core';

@Component({
  selector: 'app-toast',
  imports: [NgIf],
  templateUrl: './toast.component.html',
  styleUrl: './toast.component.css'
})
export class ToastComponent implements OnChanges {
  sucessMessege = false
  errorMessege = false
  warningMessege = false

  @Input() message: string | null = null;
  @Input() type: string | null = null;

  ngOnChanges() {
    if (this.type === "error") {
      this.errorMessege = true;
    }else  if (this.type === "warn") {
      this.warningMessege = true;
    }else  if (this.type === "success") {
      this.sucessMessege = true;
    }else{
      this.sucessMessege = this.errorMessege = this.warningMessege = false
    }
  }
}
