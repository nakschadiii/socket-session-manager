import { Socket } from "socket.io";

export interface Headers {
    [key: string]: string | string[];
}
export interface SessionSnapshot {
    id: string;
    user: string;
    active: boolean;
    lastUsedAt: number;
}
export interface ClientStatePayload {
    cid: string;
    sessions: SessionSnapshot[];
}
export interface InjectedSocket extends Socket {
    clientId?: string;
    user?: SessionSnapshot;
}