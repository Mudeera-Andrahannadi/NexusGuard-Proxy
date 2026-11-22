package com.demo.netguard;

import com.demo.netguard.demo.LocalDemoSite;
import com.demo.netguard.monitor.*;
import com.demo.netguard.proxy.ForwardProxyServer;
import com.demo.netguard.security.ClientGuard;
import com.demo.netguard.security.SignatureScanner;
import java.nio.file.*;
import java.util.*;

/** NetProxy Phase 1: Java forward proxy + connection-metadata logging + admin viewer. */
public final class NetGuardApp implements AutoCloseable {
    private final LocalDemoSite mock;
    private final EventLog log;
    private final ForwardProxyServer proxy;
    private final DashboardServer dashboard;
    /** Assembles the demo site, metadata logger, proxy, and loopback dashboard without optional guards.
     * @param proxyPort TCP port for client proxy requests
     * @param dashboardPort TCP port for the read-only dashboard
     * @param mockPort local demo destination port
     * @param events JSONL file path for connection metadata
     * @param bindIp proxy listener IPv4 address
     * @param allowlist approved client IPs when the proxy binds to a LAN address
     */
    public NetGuardApp(int proxyPort,int dashboardPort,int mockPort,Path events,
                       String bindIp,Set<String> allowlist) throws Exception {
        this(proxyPort,dashboardPort,mockPort,events,bindIp,allowlist,null,null);
    }
    /** Assembles services with optional rate limiting and request scanning.
     * A null guard disables rate limiting. A null scanner disables signature checks.
     * @param proxyPort TCP port for client proxy requests
     * @param dashboardPort TCP port for the read-only dashboard
     * @param mockPort local demo destination port
     * @param events JSONL connection metadata file
     * @param bindIp proxy listener IPv4 address
     * @param allowlist approved LAN client IPs
     * @param guard per-client request rate limiter, or null
     * @param scanner request-target and User-Agent scanner, or null
     */
    /** Assembles all services and binds the dashboard at the requested IPv4 address.
     * @param proxyPort proxy TCP listener port
     * @param dashboardPort dashboard TCP listener port
     * @param mockPort local demo-site TCP port
     * @param events persistent connection metadata file
     * @param bindIp proxy listener IPv4 address
     * @param allowlist approved client IP addresses
     * @param guard per-client rate limiter, or null
     * @param scanner request signature scanner, or null
     * @param dashboardBind loopback or private IPv4 dashboard address
     */
    public NetGuardApp(int proxyPort,int dashboardPort,int mockPort,Path events,
                       String bindIp,Set<String> allowlist,ClientGuard guard,SignatureScanner scanner) throws Exception {
        this(proxyPort,dashboardPort,mockPort,events,bindIp,allowlist,guard,scanner,"127.0.0.1");
    }
    public NetGuardApp(int proxyPort,int dashboardPort,int mockPort,Path events,
                       String bindIp,Set<String> allowlist,ClientGuard guard,SignatureScanner scanner,
                       String dashboardBind) throws Exception {
        log=new EventLog(events);
        mock=new LocalDemoSite(mockPort);
        proxy=new ForwardProxyServer(proxyPort,bindIp,allowlist,log,mock.port(),guard,scanner);
        dashboard=new DashboardServer(dashboardBind,dashboardPort,log,guard);
    }
    /** Starts the demo HTTP server, client-facing proxy listener, and dashboard server. */
    public void start(){mock.start();proxy.start();dashboard.start();}
    /** Returns the actual client-facing proxy TCP port. */
    public int proxyPort(){return proxy.port();}
    /** Returns the actual dashboard TCP port. */
    public int dashboardPort(){return dashboard.port();}
    /** Returns the actual local demo-site TCP port used by safe proxy demonstrations. */
    public int demoPort(){return mock.port();}
    /** Provides the event log holding recent proxy connection metadata. */
    public EventLog events(){return log;}
    /** Stops the dashboard, proxy, and local demo server and closes their listeners. */
    @Override public void close(){dashboard.close();proxy.close();mock.close();}
    /** Parses command-line network settings and starts the proxy, dashboard, and optional hotspot capture.
     * The arguments contain bind addresses, ports/rate limits, and an optional hotspot IPv4 subnet.
     * The allowlist file contributes client IP strings. No packet payloads are passed to the Java proxy.
     * @param args command-line options supplied by scripts/run.ps1 or scripts/run.sh
     */
    public static void main(String[] args) throws Exception {
        String bindIp="127.0.0.1",dashboardBind="127.0.0.1";
        String hotspotInterface=null;
        int maxRequests=100,windowSeconds=10,blockSeconds=60;
        for(int i=0;i<args.length;i++) {
            if(args[i].equals("--bind") && i+1<args.length)bindIp=args[++i];
            else if(args[i].equals("--hotspot-interface") && i+1<args.length)hotspotInterface=args[++i];
            else if(args[i].equals("--dashboard-bind") && i+1<args.length)dashboardBind=args[++i];
            else if(args[i].equals("--max-requests") && i+1<args.length)maxRequests=Integer.parseInt(args[++i]);
            else if(args[i].equals("--window") && i+1<args.length)windowSeconds=Integer.parseInt(args[++i]);
            else if(args[i].equals("--block") && i+1<args.length)blockSeconds=Integer.parseInt(args[++i]);
            else throw new IllegalArgumentException("Usage: [--bind <private-IPv4>] [--dashboard-bind <private-IPv4>] [--max-requests <n>] [--window <seconds>] [--block <seconds>]");
        }
        ClientGuard guard=new ClientGuard(maxRequests,windowSeconds*1000L,blockSeconds*1000L);
        Set<String> allowed=new HashSet<>();
        Path list=Path.of("config/allowed-lan-clients.txt");
        if(Files.exists(list))for(String item:Files.readAllLines(list)){
            item=item.strip();if(!item.isBlank()&&!item.startsWith("#"))allowed.add(item);
        }
        try(var app=new NetGuardApp(8888,8181,9090,Path.of("data/proxy-events.jsonl"),bindIp,allowed,guard,new SignatureScanner(),dashboardBind)){
            app.start();
            if (hotspotInterface != null) {
                try {
                    Process capture = new ProcessBuilder("python", "-B", "scripts/hotspot.py", hotspotInterface)
                        .inheritIO().start();
                    Runtime.getRuntime().addShutdownHook(new Thread(capture::destroy));
                    capture.onExit().thenAccept(done -> System.err.println(
                        "Hotspot capture stopped (exit " + done.exitValue() + "). Check the interface and Administrator permissions."));
                } catch (java.io.IOException ex) {
                    System.err.println("Could not start hotspot capture: " + ex.getMessage());
                }
            }
            System.out.println("Proxy listening: "+bindIp+":"+app.proxyPort());
            System.out.println("Rate limit: "+maxRequests+" connections per "+windowSeconds+"s per client, then blocked for "+blockSeconds+"s");
            System.out.println("Signature checks: directory traversal, SQL injection, XSS, scanner User-Agents");
            System.out.println("Dashboard (no login, keep it private): http://"+dashboardBind+":"+app.dashboardPort());
            System.out.println("Local-only demo destination: http://127.0.0.1:"+app.demoPort());
            System.out.println("Configure a browser/curl HTTP(S) explicit proxy. Ctrl+C to stop.");
            Thread.currentThread().join();
        }
    }
}
