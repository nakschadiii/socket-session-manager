import { useRef, useEffect, createContext, useContext } from "react";
import { Manager } from "socket.io-client";

export const SocketManagerContext = createContext<Manager | null>(null);

export function useSocketManager() {
    const context = useContext(SocketManagerContext);
    if (!context) {
        throw new Error("useSocketManager must be used within a SocketManagerProvider");
    }
    return context;
}

export function SocketManagerProvider({ children, url, options }: { children: React.ReactNode; url: string, options?: any }) {
    const socketManager = useRef<Manager>(new Manager(url, {
        ...options,
        withCredentials: true,
        autoConnect: false
    }));

    useEffect(() => {
        const refreshInProgress = { current: false };

        function onOpen(err) {
            if (err) {
                console.error(err);
                return;
            }

            for (const [nsp, socketNsp] of Object.entries(socketManager.current.nsps)) {
                socketNsp.disconnect();
                socketNsp.connect();

                socketNsp.on("refresh-cookies", (from) => {
                    if (refreshInProgress.current) {
                        console.log("refresh ignored (already in progress)", nsp);
                        return;
                    }

                    refreshInProgress.current = true;

                    console.log("refresh-cookies handled by", nsp, from);

                    for (const s of Object.values(socketManager.current.nsps)) {
                        s.off("refresh-cookies");
                        s.disconnect();
                    }

                    socketManager.current._close();
                    socketManager.current.open((err) => {
                        refreshInProgress.current = false;
                        onOpen(err);
                    });
                });
            }
        }

        socketManager.current.open(onOpen);

        return () => {
            refreshInProgress.current = true;

            for (const socketNsp of Object.values(socketManager.current.nsps)) {
                socketNsp.removeAllListeners();
                socketNsp.disconnect();
            }

            socketManager.current._close();
        };
    }, []);

    return <SocketManagerContext.Provider value={socketManager.current}>
        {children}
    </SocketManagerContext.Provider>;
}
