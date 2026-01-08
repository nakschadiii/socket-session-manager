import jwt from "jsonwebtoken";
import crypto from "crypto";
import { parse, serialize } from "cookie";
import { Server } from "socket.io";
import type { SessionSnapshot, Headers, ClientStatePayload, InjectedSocket } from "./types";

/**
 * Gestionnaire d'état client pour la gestion des sessions et des cookies.
 * Permet de synchroniser l'état client via JWT et de gérer les sessions utilisateur.
 */
export class ClientStateManager {
  private JWT_SECRET: string;
  private getSessions: (clientId: string) => SessionSnapshot[];

  /**
   * Constructeur du gestionnaire d'état client.
   * @param JWT_SECRET La clé secrète pour signer et vérifier les JWT.
   * @param getSessions Fonction pour récupérer les sessions d'un client.
   */
  constructor(
    JWT_SECRET: string,
    getSessions: (clientId: string) => SessionSnapshot[]
  ) {
    this.JWT_SECRET = JWT_SECRET;
    this.getSessions = getSessions;
  }
  
  /**
   * Ajoute un cookie Set-Cookie aux en-têtes.
   * @param headers Les en-têtes HTTP.
   * @param name Le nom du cookie.
   * @param value La valeur du cookie.
   * @param options Les options du cookie.
   */
  public addSetCookie = (headers: Headers, name: string, value: string, options: any) => {
        const cookie = serialize(name, value, options);
        const existing = headers["set-cookie"] ?? [];
        headers["set-cookie"] = Array.isArray(existing)
            ? [...existing, cookie]
            : [existing, cookie];
    }
    
    /**
     * Définit un cookie avec des options par défaut.
     * @param headers Les en-têtes HTTP.
     * @param name Le nom du cookie.
     * @param value La valeur du cookie.
     * @param maxAge La durée de vie maximale en secondes (par défaut 86400).
     */
    public setCookie = (headers: Headers, name: string, value: string, maxAge = 86400) => {
        this.addSetCookie(headers, name, value, {
            sameSite: "none",
            httpOnly: true,
            secure: true,
            maxAge,
            path: "/",
        });
    }
    
    /**
     * Signe un payload JWT.
     * @param payload Le payload à signer.
     * @param expiresIn La durée d'expiration (par défaut "24h").
     * @returns Le token JWT signé.
     */
    public signJwt = <T>(payload: T, expiresIn = "24h"): string => {
        return jwt?.sign(payload as object, this.JWT_SECRET, { expiresIn } as jwt.SignOptions);
    }
    
    /**
     * Vérifie et décode un token JWT.
     * @param token Le token JWT à vérifier.
     * @returns Le payload décodé ou null si invalide.
     */
    public verifyJwt = <T>(token?: string): T | null => {
        try {
            if (!token) return null;
            return jwt.verify(token, this.JWT_SECRET) as T;
        } catch {
            return null;
        }
    }
    
    /**
     * Synchronise l'état client en définissant un cookie JWT.
     * @param headers Les en-têtes HTTP.
     * @param request La requête HTTP.
     */
    public syncClientState = (headers: any, request: any) => {
        const cookies = parse(request?.headers?.cookie ?? "");
        const state = this.verifyJwt<ClientStatePayload>(cookies.cisum_state);
    
        const cid = state?.cid ?? crypto.randomUUID();
    
        const sessions = this?.getSessions(cid)
            .filter(s => s.active)
            .map<SessionSnapshot>(s => ({
                id: s.id,
                user: s.user,
                active: s.active,
                lastUsedAt: s.lastUsedAt ?? 0,
            }));
    
        const payload: ClientStatePayload = {
            cid,
            sessions,
        };
    
        this.setCookie(
            headers,
            "cisum_state",
            this.signJwt<ClientStatePayload>(payload)
        );
    }
    
    /**
     * Vérifie si la session du socket est obsolète et émet un événement de rafraîchissement si nécessaire.
     * @param socket Le socket à vérifier.
     * @param next La fonction de continuation.
     */
    public checkOutdatedSession = (socket: any, next: Function) => {
        try {
            const cookies = parse(socket.request.headers.cookie ?? "");
            const state = this.verifyJwt<ClientStatePayload>(cookies.cisum_state);
    
            if (!state) throw new Error("Invalid client state");
    
            const storeSession = this.getSessions(state.cid).filter(s => s.active);
    
            const isOutdated =
                storeSession.length !== state.sessions.length ||
                !storeSession.every(session => state.sessions.find(s =>
                    s.id === session.id &&
                    s.user === session.user
                    && s.active
                    && s.lastUsedAt === session.lastUsedAt
                ));
    
            if (isOutdated) socket.emit("refresh-cookies", "middleware");
    
            socket.join(`client.${state.cid}`);
        } catch (e) {
            socket.emit("refresh-cookies", "middleware_error");
            console.log("checkOutdatedSession error", e);
        } finally {
            next();
        }
    }
    
    /**
     * Injecte l'ID client dans le socket.
     * @param socket Le socket.
     * @param next La fonction de continuation.
     */
    public injectClientId = (socket: InjectedSocket, next: Function) => {
        try {
            const state = this.getSessionState(socket);
            socket.clientId = state?.cid;

            next();
        } catch (error) {
            next(new Error("unauthorized"));
        }
    }
    
    /**
     * Injecte la session utilisateur dans le socket.
     * @param authorizeNext Si true, autorise la continuation même sans utilisateur.
     * @returns Une fonction middleware pour Socket.IO.
     */
    public injectUserSession = (authorizeNext: boolean = false) => {
        return (socket: InjectedSocket, next: Function) => {
            try {
                const state = this.getSessionState(socket);
                const user = this.resolveActiveSession(state?.sessions!);
        
                if (!user && !authorizeNext) {
                    return next(new Error("unauthorized"));
                }
        
                socket.user = user!;
                if(next && authorizeNext) next();
            } catch (error) {
                if (next) next(new Error("unauthorized"));
            }
        }
    }
    
    /**
     * Récupère l'état de session à partir du socket.
     * @param socket Le socket.
     * @returns L'état de session.
     */
    public getSessionState = (socket: any) => {
        const cookies = parse(socket.request.headers.cookie ?? "");
        const state = this.verifyJwt<ClientStatePayload>(cookies.cisum_state);
        return state;
    }
    
    /**
     * Résout la session active la plus récente.
     * @param sessions La liste des sessions.
     * @returns La session active ou null.
     */
    public resolveActiveSession = (sessions: SessionSnapshot[]): SessionSnapshot | null => {
        if (!sessions.length) return null;
    
        const lastUsed = sessions
            .filter(s => s.active)
            .sort((a, b) => b.lastUsedAt - a.lastUsedAt)[0];
    
        if (lastUsed) return lastUsed;
    
        return sessions.find(s => s.active) ?? null;
    }
}

 /**
  * Synchronise le gestionnaire d'état client avec Socket.IO.
  * @param io L'instance Socket.IO.
  * @param refreshCookieNspace L'espace de noms pour le rafraîchissement des cookies (par défaut "/").
  * @param secret La clé secrète JWT (par défaut "secret").
  * @param session L'objet session avec une méthode get.
  * @returns Un objet avec clientRefresh et les méthodes du CSM.
  */
export default function({ io, refreshCookieNspace = "/", secret = "secret", session }: {
    io: Server;
    refreshCookieNspace?: string;
    secret?: string;
    session: {
        get: (clientId: string) => SessionSnapshot[];
    };
}) {
    const csm = new ClientStateManager(secret, session?.get);

    io.engine.on("initial_headers", csm.syncClientState);
    io.engine.on("headers", csm.syncClientState);

    const clientRefresh = (clientID: string) => io.of(refreshCookieNspace).to(`client.${clientID}`).emit('refresh-cookies', 'database');

    io.of(refreshCookieNspace).use(csm.injectClientId);
    io.of(refreshCookieNspace).use(csm.checkOutdatedSession);

    return {
        clientRefresh,
        ...csm
    };
}