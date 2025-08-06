// import { Injectable } from '@angular/core';
// // import { Subject } from 'rxjs';

// @Injectable({ providedIn: 'root' })
// export class WebSocketService {
//     // private socket: WebSocket | null = null;
//     // private statusSubject = new Subject<any>();

//     // status$ = this.statusSubject.asObservable();

//     // connect(scanId: string): void {
//     //     const wsUrl = `ws://localhost:8000/ws/scan-status/${scanId}`;
//     //     this.socket = new WebSocket(wsUrl);

//     //     this.socket.onopen = () => {
//     //         console.log('WebSocket connected');
//     //     };

//     //     this.socket.onmessage = (event) => {
//     //         const data = JSON.parse(event.data);
//     //         this.statusSubject.next(data);
//     //     };

//     //     this.socket.onerror = (error) => {
//     //         console.error('WebSocket error:', error);
//     //     };

//     //     this.socket.onclose = () => {
//     //         console.log('WebSocket closed');
//     //     };
//     // }

//     // disconnect(): void {
//     //     this.socket?.close();
//     //     this.socket = null;
//     // }
// }


import { Injectable } from '@angular/core';

@Injectable({ providedIn: 'root' })
export class WebSocketService {
  connect(scanId: string): void {
    // No WebSocket logic (dummy)
    console.log('WebSocketService.connect called with:', scanId);
  }

  disconnect(): void {
    // No disconnect logic
    console.log('WebSocketService.disconnect called');
  }
}
