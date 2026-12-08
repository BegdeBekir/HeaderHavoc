package io.github.begdebekir.burp.headerhavoc;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.Http;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.scanner.AuditResult;
import burp.api.montoya.scanner.ConsolidationAction;
import burp.api.montoya.scanner.audit.insertionpoint.AuditInsertionPoint;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import burp.api.montoya.scanner.scancheck.ActiveScanCheck;
import burp.api.montoya.scanner.scancheck.PassiveScanCheck;
import burp.api.montoya.scanner.scancheck.ScanCheckType;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import io.github.begdebekir.burp.common.Issues;
import io.github.begdebekir.burp.common.Net;
import io.github.begdebekir.burp.common.ResultsTable;
import io.github.begdebekir.burp.common.Text;
import io.github.begdebekir.burp.common.Ui;
import io.github.begdebekir.burp.common.Workers;

import javax.swing.*;
import java.awt.*;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.atomic.AtomicInteger;

/** HeaderHavoc — CORS misconfiguration and Host header injection testing. */
public class HeaderHavocExtension implements BurpExtension {
    static final String NAME = "HeaderHavoc";
    static final String CORS_BG = "Cross-Origin Resource Sharing tells browsers which other origins may read a response. If the server reflects untrusted "
            + "origins and allows credentials, a malicious website can read the victim's authenticated data (API responses, CSRF tokens, PII).";
    static final String CORS_FIX = "Compare the Origin header against an exact allow-list of trusted origins. Never reflect arbitrary origins or 'null', "
            + "and only send Access-Control-Allow-Credentials: true for origins that truly need it. Add 'Vary: Origin'.";
    static final String HOST_BG = "Applications that build absolute URLs from the Host or X-Forwarded-Host header can be tricked into generating links to an "
            + "attacker's domain: password reset poisoning, web cache poisoning, open redirects and routing-based SSRF.";
    static final String HOST_FIX = "Build absolute URLs from a configured canonical host name, not from request headers. Configure the reverse proxy to "
            + "overwrite (not forward) X-Forwarded-Host and reject unknown Host values.";

    private MontoyaApi api;
    private ExecutorService pool;
    private ResultsTable table;
    private final AtomicInteger n = new AtomicInteger();

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        api.extension().setName(NAME);
        pool = Workers.pool(api, "headerhavoc", 3);
        api.scanner().registerActiveScanCheck(new CorsCheck(), ScanCheckType.PER_REQUEST);
        api.scanner().registerActiveScanCheck(new HostCheck(), ScanCheckType.PER_REQUEST);
        api.scanner().registerActiveScanCheck(new RoutingCheck(), ScanCheckType.PER_HOST);
        api.scanner().registerPassiveScanCheck(new PassiveCors(), ScanCheckType.PER_REQUEST);
        api.userInterface().registerContextMenuItemsProvider(new Menu());
        SwingUtilities.invokeLater(() -> {
            table = new ResultsTable(api, new String[]{"#", "Test", "URL", "Probe", "Sent", "Result", "Risk"},
                    new Class<?>[]{Integer.class, String.class, String.class, String.class, String.class, String.class, String.class});
            table.persistIn("table");
            table.setColumnWidths(40, 50, 360, 200, 280, 300, 70);
            table.addToolbarComponent(Ui.button("CORS PoC…", e -> exportPocs()));
            JPanel root = new JPanel(new BorderLayout());
            root.add(Ui.header("HeaderHavoc — CORS & Host header attacks",
                    "Right-click a request → <b>HeaderHavoc: test CORS</b> / <b>test Host header</b>. Both also run as active scan checks; "
                            + "a passive check flags dangerous CORS headers already present in your traffic."), BorderLayout.NORTH);
            root.add(table, BorderLayout.CENTER);
            Ui.themed(api, root);
            api.userInterface().registerSuiteTab(NAME, root);
        });
        api.logging().logToOutput(NAME + " loaded.");
    }

    static AuditIssueSeverity sev(HavocLogic.Risk r) {
        return switch (r) {
            case HIGH -> AuditIssueSeverity.HIGH;
            case MEDIUM -> AuditIssueSeverity.MEDIUM;
            case LOW -> AuditIssueSeverity.LOW;
            default -> AuditIssueSeverity.INFORMATION;
        };
    }

    // ------------------------------------------------------------------ CORS

    static String poc(HttpRequest probe, String origin, boolean credentials) {
        return HavocLogic.corsPoc(probe.url(), probe.method(), probe.headerValue("Content-Type"), probe.bodyToString(), origin, credentials);
    }

    /** PoC pages for every High / Medium CORS row, one file. */
    String pocs() {
        StringBuilder all = new StringBuilder();
        for (ResultsTable.Row row : table.rows()) {
            String risk = String.valueOf(row.value(6));
            if (!"CORS".equals(row.value(1)) || !(risk.equals("HIGH") || risk.equals("MEDIUM"))) continue;
            HttpRequestResponse rr = row.messages().get("Probe");
            if (rr == null || rr.response() == null) continue;
            String origin = rr.request().headerValue("Origin");
            boolean creds = "true".equalsIgnoreCase(String.valueOf(rr.response().headerValue("Access-Control-Allow-Credentials")).trim());
            all.append("<!-- ").append(HavocLogic.htmlEsc(String.valueOf(row.value(3)))).append(" -->\n").append(poc(rr.request(), origin, creds)).append('\n');
        }
        return all.toString();
    }

    private void exportPocs() {
        String text = pocs();
        if (text.isEmpty()) {
            JOptionPane.showMessageDialog(Ui.parent(api, table), "No High or Medium CORS findings in the table yet.");
            return;
        }
        JFileChooser fc = new JFileChooser();
        fc.setSelectedFile(new java.io.File("cors-poc.html"));
        if (fc.showSaveDialog(Ui.parent(api, table)) != JFileChooser.APPROVE_OPTION) return;
        java.io.File f = fc.getSelectedFile();
        Workers.run(api, pool, () -> {
            try {
                java.nio.file.Files.writeString(f.toPath(), text, java.nio.charset.StandardCharsets.UTF_8);
                api.logging().logToOutput(NAME + ": CORS proof of concept written to " + f);
            } catch (java.io.IOException ex) {
                api.logging().logToError(NAME + ": could not write " + f + ": " + ex.getMessage());
            }
        });
    }

    List<AuditIssue> testCors(HttpRequestResponse base, Http http, boolean toTable) {
        List<AuditIssue> issues = new ArrayList<>();
        HttpRequest req = base.request();
        String rand = Text.rand(5);
        List<String> trusted = new ArrayList<>();
        trusted.add(req.headerValue("Origin"));
        trusted.add(req.headerValue("Referer"));
        for (HavocLogic.OriginProbe p : HavocLogic.origins(req.httpService().host(), req.httpService().secure(), rand, trusted)) {
            HttpRequestResponse rr = Net.send(http, Net.setHeader(req, "Origin", p.origin()));
            if (rr == null) continue;
            String acao = rr.response().headerValue("Access-Control-Allow-Origin");
            String acac = rr.response().headerValue("Access-Control-Allow-Credentials");
            HavocLogic.CorsResult r = HavocLogic.evaluate(p.origin(), acao, acac);
            HavocLogic.Risk risk = HavocLogic.risk(p, r);
            if (toTable && table != null) {
                table.add(new Object[]{n.incrementAndGet(), "CORS", Text.truncate(req.url(), 140), p.label(), "Origin: " + p.origin(),
                                "ACAO: " + (acao == null ? "-" : acao) + " | ACAC: " + (acac == null ? "-" : acac), risk.name()},
                        risk == HavocLogic.Risk.HIGH ? ResultsTable.RED : risk == HavocLogic.Risk.MEDIUM ? ResultsTable.ORANGE
                                : risk == HavocLogic.Risk.LOW ? ResultsTable.YELLOW : null, "Probe", rr);
            }
            if (risk == HavocLogic.Risk.NONE) continue;
            boolean vary = rr.response().hasHeader("Vary") && rr.response().headerValue("Vary").toLowerCase().contains("origin");
            issues.add(Issues.issue("CORS misconfiguration: " + p.label() + (r.credentials() ? " with credentials" : ""),
                    "The server answered the request with " + Issues.code("Origin: " + p.origin()) + " with "
                            + Issues.code("Access-Control-Allow-Origin: " + acao)
                            + (r.credentials() ? " and " + Issues.code("Access-Control-Allow-Credentials: true") + "." : " (no credentials).")
                            + "<br><br>" + Text.html(p.why())
                            + (r.credentials() ? "" : "<br>Without credentials only unauthenticated data is exposed, which lowers the impact.")
                            + (vary ? "" : "<br><b>Vary: Origin</b> is missing, so a cache may serve this response to other origins.")
                            + (risk == HavocLogic.Risk.HIGH || risk == HavocLogic.Risk.MEDIUM
                            ? "<br><br><b>Proof of concept</b> (also available from the HeaderHavoc tab → <i>CORS PoC…</i>):<pre>" + Text.html(poc(rr.request(), p.origin(), r.credentials())) + "</pre>" : ""),
                    CORS_FIX, CORS_BG, base, sev(risk), AuditIssueConfidence.CERTAIN, Issues.mark(rr, p.origin(), p.origin())));
        }
        return issues;
    }

    private final class CorsCheck implements ActiveScanCheck {
        @Override public String checkName() { return "HeaderHavoc CORS"; }

        @Override
        public AuditResult doCheck(HttpRequestResponse base, AuditInsertionPoint ip, Http http) {
            if (Net.isStatic(base.request())) return AuditResult.auditResult();
            return AuditResult.auditResult(testCors(base, http, false));
        }

        @Override
        public ConsolidationAction consolidateIssues(AuditIssue a, AuditIssue b) {
            return Issues.consolidate(a, b);
        }
    }

    private final class PassiveCors implements PassiveScanCheck {
        @Override public String checkName() { return "HeaderHavoc passive CORS"; }

        @Override
        public AuditResult doCheck(HttpRequestResponse rr) {
            if (!Net.ok(rr)) return AuditResult.auditResult();
            String acao = rr.response().headerValue("Access-Control-Allow-Origin");
            String acac = rr.response().headerValue("Access-Control-Allow-Credentials");
            String origin = rr.request().headerValue("Origin");
            if (acao == null) return AuditResult.auditResult();
            boolean creds = "true".equalsIgnoreCase(acac == null ? "" : acac.trim());
            if (acao.trim().equals("null") && creds) {
                return AuditResult.auditResult(Issues.issue("CORS trusts the null origin with credentials",
                        "The response allows the " + Issues.code("null") + " origin with credentials.",
                        CORS_FIX, CORS_BG, rr, AuditIssueSeverity.HIGH, AuditIssueConfidence.FIRM, Issues.markResponse(rr, "Access-Control-Allow-Origin")));
            }
            if (origin != null && creds && acao.trim().equalsIgnoreCase(origin.trim())
                    && !origin.toLowerCase().contains(rr.request().httpService().host().toLowerCase())) {
                return AuditResult.auditResult(Issues.issue("CORS allows a cross-origin site with credentials",
                        "The origin " + Issues.code(origin) + " is allowed to read this response with credentials. "
                                + "Run the active check (or right-click → HeaderHavoc) to see whether arbitrary origins are reflected.",
                        CORS_FIX, CORS_BG, rr, AuditIssueSeverity.INFORMATION, AuditIssueConfidence.CERTAIN, Issues.markResponse(rr, origin)));
            }
            return AuditResult.auditResult();
        }

        @Override
        public ConsolidationAction consolidateIssues(AuditIssue a, AuditIssue b) {
            return Issues.consolidate(a, b);
        }
    }

    // ----------------------------------------------------------------- Host

    List<AuditIssue> testHost(HttpRequestResponse original, Http http, boolean toTable) {
        List<AuditIssue> issues = new ArrayList<>();
        HttpRequest req = original.request();
        HttpRequestResponse base = Net.ok(original) ? original : Net.send(http, req);
        if (base == null) return issues;
        String canary = "hh" + Text.rand(6) + ".example";
        for (HavocLogic.HostProbe p : HavocLogic.hostProbes(req.httpService().host(), canary)) {
            HttpRequest attack = Net.setHeader(req, p.header(), p.value());
            String bust = "hhcb=" + Text.rand(6);          // keep poisoned responses out of shared caches
            attack = attack.withPath(attack.path() + (attack.path().contains("?") ? "&" : "?") + bust);
            HttpRequestResponse rr = Net.send(http, attack);
            if (rr == null) continue;
            List<String> where = HavocLogic.reflections(rr.response().toString(), canary);
            boolean inLocation = where.stream().anyMatch(w -> w.equalsIgnoreCase("header Location"));
            boolean inUrl = where.stream().anyMatch(w -> w.startsWith("body URL"));
            String headersPart = rr.response().toString().split("\r?\n\r?\n", 2)[0];
            boolean cache = HavocLogic.cacheable(headersPart);
            boolean reset = HavocLogic.resetLike(req.path());
            HavocLogic.Risk risk = where.isEmpty() ? HavocLogic.Risk.NONE
                    : (reset && (inUrl || where.contains("body"))) || (cache && (inUrl || inLocation)) ? HavocLogic.Risk.HIGH
                    : inLocation || inUrl ? HavocLogic.Risk.MEDIUM : HavocLogic.Risk.LOW;
            if (toTable && table != null) {
                table.add(new Object[]{n.incrementAndGet(), "Host", Text.truncate(req.url(), 140), p.label(), p.header() + ": " + p.value(),
                                where.isEmpty() ? "not reflected (status " + rr.response().statusCode() + ")" : "reflected in " + String.join(", ", where)
                                        + (cache ? " [cacheable]" : ""), risk.name()},
                        risk == HavocLogic.Risk.HIGH ? ResultsTable.RED : risk == HavocLogic.Risk.MEDIUM ? ResultsTable.ORANGE
                                : risk == HavocLogic.Risk.LOW ? ResultsTable.YELLOW : null,
                        new LinkedHashMap<>(java.util.Map.of("Probe", Issues.mark(rr, p.value(), canary, canary.replace(".", "-")))));
            }
            if (risk == HavocLogic.Risk.NONE) continue;
            String impact = inLocation ? "The server redirects to the injected host: redirect / cache poisoning."
                    : inUrl ? "Absolute URLs in the page (links, scripts or forms) point to the injected host."
                    : "The injected host is reflected in the response.";
            if (reset) impact += "<br><b>This looks like a password-reset / verification endpoint:</b> if the e-mailed link is built the same way, "
                    + "victims receive a link to the attacker's host and leak their token (password reset poisoning).";
            if (cache) impact += "<br><b>The response appears cacheable:</b> test for web cache poisoning (the scan used a cache-buster parameter).";
            issues.add(Issues.issue("Host header injection via " + p.label(),
                    "Sending " + Issues.code(p.header() + ": " + p.value()) + " made the application use the attacker-controlled host "
                            + Issues.code(canary) + " (" + Text.html(String.join(", ", where)) + ").<br><br>" + impact,
                    HOST_FIX, HOST_BG, base, sev(risk), inLocation || inUrl ? AuditIssueConfidence.FIRM : AuditIssueConfidence.TENTATIVE,
                    base, Issues.mark(rr, p.value(), canary, canary.replace(".", "-"))));
        }
        return issues;
    }

    private final class HostCheck implements ActiveScanCheck {
        @Override public String checkName() { return "HeaderHavoc Host header"; }

        @Override
        public AuditResult doCheck(HttpRequestResponse base, AuditInsertionPoint ip, Http http) {
            if (Net.isStatic(base.request())) return AuditResult.auditResult();
            return AuditResult.auditResult(testHost(base, http, false));
        }

        @Override
        public ConsolidationAction consolidateIssues(AuditIssue a, AuditIssue b) {
            return Issues.consolidate(a, b);
        }
    }

    // ------------------------------------------------ routing-based SSRF

    private volatile burp.api.montoya.collaborator.CollaboratorClient collab;
    private volatile boolean collabTried;

    private burp.api.montoya.collaborator.CollaboratorClient collab() {
        if (!collabTried) {
            collabTried = true;
            try {
                collab = api.collaborator().createClient();
            } catch (Exception e) {
                api.logging().logToOutput("HeaderHavoc: Burp Collaborator not available (" + e.getMessage() + "); routing-based SSRF test disabled.");
            }
        }
        return collab;
    }

    /**
     * Routing-based SSRF: front-end proxies and load balancers that route by the Host header (or by an absolute URL in the request
     * line) can be made to send the request to any host. Each probe points at its own Collaborator payload; an HTTP interaction
     * proves that the infrastructure forwarded the request — the first step to reaching internal hosts.
     */
    List<AuditIssue> testRouting(HttpRequestResponse base, Http http, boolean toTable) {
        List<AuditIssue> issues = new ArrayList<>();
        var client = collab();
        if (client == null) return issues;
        HttpRequest req = base.request();
        Map<String, Object[]> sent = new LinkedHashMap<>();
        for (String probe : HavocLogic.ROUTING_PROBES) {
            String host;
            try {
                host = client.generatePayload().toString();
            } catch (Exception e) {
                return issues;
            }
            HttpRequest r = HavocLogic.routingRequest(probe, req, host);
            HttpRequestResponse rr = Net.send(http, r);
            sent.put(host, new Object[]{probe, rr != null ? rr : burp.api.montoya.http.message.HttpRequestResponse.httpRequestResponse(r, null)});
        }
        Map<String, burp.api.montoya.collaborator.InteractionType> seen = new LinkedHashMap<>();
        for (int attempt = 0; attempt < 3; attempt++) {
            Workers.sleep(1500);
            for (String host : sent.keySet()) {
                try {
                    for (var i : client.getInteractions(burp.api.montoya.collaborator.InteractionFilter.interactionPayloadFilter(host))) {
                        if (i.type() == burp.api.montoya.collaborator.InteractionType.HTTP || !seen.containsKey(host)) seen.put(host, i.type());
                    }
                } catch (Exception ignored) {
                    // keep polling the others
                }
            }
            if (seen.size() == sent.size()) break;
        }
        for (Map.Entry<String, Object[]> e : sent.entrySet()) {
            String probe = (String) e.getValue()[0];
            HttpRequestResponse rr = (HttpRequestResponse) e.getValue()[1];
            var type = seen.get(e.getKey());
            boolean http_ = type == burp.api.montoya.collaborator.InteractionType.HTTP;
            if (toTable && table != null) table.add(new Object[]{n.incrementAndGet(), "Routing", Text.truncate(req.url(), 140), probe, e.getKey(),
                            type == null ? "no interaction" : type.name() + " interaction from the target", type == null ? "NONE" : http_ ? "HIGH" : "MEDIUM"},
                    type == null ? null : http_ ? ResultsTable.RED : ResultsTable.ORANGE, "Probe", rr);
            if (type == null) continue;
            issues.add(Issues.issue((http_ ? "Routing-based SSRF via " : "External service interaction via ") + probe,
                    "The request was sent with " + Text.html(HavocLogic.routingDescription(probe, e.getKey())) + " and the target infrastructure made a <b>"
                            + type.name() + "</b> interaction with that host. "
                            + (http_ ? "A front-end proxy or load balancer forwards requests to whatever host the client names: point it at internal "
                            + "addresses (e.g. <code>192.168.0.1</code>, <code>localhost</code>, admin panels) to reach systems that are not exposed."
                            : "Only DNS was observed: the host name is resolved, so request forwarding may be possible behind a firewall."),
                    "Route requests only to an allow-list of virtual hosts, reject unknown Host values and absolute-form request targets at the edge.",
                    HOST_BG, base, http_ ? AuditIssueSeverity.HIGH : AuditIssueSeverity.MEDIUM,
                    http_ ? AuditIssueConfidence.CERTAIN : AuditIssueConfidence.FIRM, rr));
        }
        return issues;
    }

    private final class RoutingCheck implements ActiveScanCheck {
        @Override public String checkName() { return "HeaderHavoc routing-based SSRF"; }

        @Override
        public AuditResult doCheck(HttpRequestResponse base, AuditInsertionPoint ip, Http http) {
            return AuditResult.auditResult(testRouting(base, http, false));
        }

        @Override
        public ConsolidationAction consolidateIssues(AuditIssue a, AuditIssue b) {
            return Issues.consolidate(a, b);
        }
    }

    // ---------------------------------------------------------- context menu

    private void reportAll(List<AuditIssue> issues) {
        for (AuditIssue i : issues) {
            try {
                api.siteMap().add(i);
            } catch (Exception ignored) {
                // Community edition
            }
        }
    }

    private final class Menu implements ContextMenuItemsProvider {
        @Override
        public List<Component> provideMenuItems(ContextMenuEvent event) {
            List<HttpRequestResponse> sel = new ArrayList<>(event.selectedRequestResponses());
            event.messageEditorRequestResponse().ifPresent(m -> sel.add(m.requestResponse()));
            if (sel.isEmpty()) return List.of();
            JMenuItem cors = new JMenuItem("HeaderHavoc: test CORS (" + sel.size() + ")");
            cors.addActionListener(e -> sel.forEach(rr -> Workers.run(api, pool, () -> reportAll(testCors(rr, api.http(), true)))));
            JMenuItem host = new JMenuItem("HeaderHavoc: test Host header injection (" + sel.size() + ")");
            host.addActionListener(e -> sel.forEach(rr -> Workers.run(api, pool, () -> reportAll(testHost(rr, api.http(), true)))));
            JMenuItem both = new JMenuItem("HeaderHavoc: run all tests");
            both.addActionListener(e -> sel.forEach(rr -> Workers.run(api, pool, () -> {
                reportAll(testCors(rr, api.http(), true));
                reportAll(testHost(rr, api.http(), true));
                reportAll(testRouting(rr, api.http(), true));
            })));
            JMenuItem routing = new JMenuItem("HeaderHavoc: test routing-based SSRF (Collaborator)");
            routing.addActionListener(e -> sel.forEach(rr -> Workers.run(api, pool, () -> reportAll(testRouting(rr, api.http(), true)))));
            return List.of(cors, host, routing, both);
        }
    }
}
