import { Injectable } from '@angular/core';
import { Subject } from 'rxjs';

@Injectable({ providedIn: 'root' })
export class WebSocketService {
    private socket: WebSocket | null = null;
    private statusSubject = new Subject<any>();

    status$ = this.statusSubject.asObservable();

    connect(scanId: string): void {
        const wsUrl = `ws://localhost:8000/ws/scan-status/${scanId}`;
        this.socket = new WebSocket(wsUrl);

        this.socket.onopen = () => {
            console.log('WebSocket connected');
        };

        this.socket.onmessage = (event) => {
            const data = JSON.parse(event.data);
            this.statusSubject.next(data);
        };

        this.socket.onerror = (error) => {
            console.error('WebSocket error:', error);
        };

        this.socket.onclose = () => {
            console.log('WebSocket closed');
        };
    }

    disconnect(): void {
        this.socket?.close();
        this.socket = null;
    }
}