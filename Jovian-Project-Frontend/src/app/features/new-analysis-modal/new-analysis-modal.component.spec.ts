import { ComponentFixture, TestBed } from '@angular/core/testing';

import { NewAnalysisModalComponent } from './new-analysis-modal.component';

describe('NewAnalysisModalComponent', () => {
  let component: NewAnalysisModalComponent;
  let fixture: ComponentFixture<NewAnalysisModalComponent>;

  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [NewAnalysisModalComponent]
    })
    .compileComponents();

    fixture = TestBed.createComponent(NewAnalysisModalComponent);
    component = fixture.componentInstance;
    fixture.detectChanges();
  });

  it('should create', () => {
    expect(component).toBeTruthy();
  });
});
