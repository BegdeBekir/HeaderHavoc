package io.github.begdebekir.burp.resetpoison;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.collaborator.CollaboratorClient;
import burp.api.montoya.collaborator.CollaboratorPayload;
import burp.api.montoya.collaborator.Interaction;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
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
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * ResetPoison — proof-based password-reset link poisoning.
 *
 * <p>For a captured reset (invite / magic-link / verification) request that sends an email to the tester's own test
 * account, ResetPoison first replays it unchanged (the control), then sends one variant per client-controlled host
 * input (Host, forwarded-host headers, absolute-URI request line), each carrying its own Burp Collaborator host. The
 * link in the delivered email points at whatever host the application used; when the mailbox client (or a link
 * scanner) fetches or resolves it, Collaborator records an interaction for that variant's unique id. That
 * interaction — not a reflected header — is the proof.</p>
 */
public class ResetPoisonExtension implements BurpExtension {
    static final String NAME = "ResetPoison";
    static final String ISSUE_NAME = "Password reset link poisoning (ResetPoison)";
    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("HH:mm:ss");
    private static final long POLL_INTERVAL_MS = 2000;

    private MontoyaApi api;
    /** One run at a time: every variant sends a real email, so runs are queued, never parallel. */
    private ExecutorService pool;
    private ResultsTable table;
    private final AtomicInteger counter = new AtomicInteger();
    private final AtomicInteger runs = new AtomicInteger();
    private final AtomicInteger requestsSent = new AtomicInteger();
    private final AtomicInteger findings = new AtomicInteger();
    /** Bumped by Stop and on unload; a run started under an older generation stops at its next step. */
    private final AtomicInteger generation = new AtomicInteger();

    private volatile CollaboratorClient collab;
    private volatile boolean collabTried;

    private JTextArea inputs;
    private JSpinner delaySec;
    private JSpinner pollSec;
    private JSpinner cap;
    private JCheckBox ownAccount;
    private JCheckBox scopeOnly;
    private JCheckBox reportIssues;
    private JLabel stats;
    private JLabel status;

    /** Settings captured on the EDT when a run is requested, so workers never read Swing components. */
    record Settings(List<Variant> variants, int cap, int delaySec, int pollSec,
                    boolean ownAccount, boolean scopeOnly, boolean reportIssues) {}

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        api.extension().setName(NAME);
        pool = Workers.pool(api, "resetpoison", 1);
        collaborator(); // created once, off the EDT
        SwingUtilities.invokeLater(() -> {
            JComponent ui = buildUi();
            Ui.themed(api, ui);
            api.userInterface().registerSuiteTab(NAME, ui);
        });
        api.userInterface().registerContextMenuItemsProvider(new Menu());
        api.extension().registerUnloadingHandler(() -> {
            generation.incrementAndGet();
            if (pool != null) pool.shutdownNow();
            if (table != null) table.saveNow();
        });
        api.logging().logToOutput(NAME + " loaded. Capture a password-reset request for a test account you own, then "
                + "right-click it and choose \"ResetPoison: test this reset request\". Proof needs Burp Collaborator (Professional).");
    }

    // ------------------------------------------------------------------ UI

    private JComponent buildUi() {
        Font mono = Ui.mono(api);
        inputs = Ui.area(9, Ui.pref(api, "rp.inputs", Variant.DEFAULT_INPUTS), mono);
        delaySec = new JSpinner(new SpinnerNumberModel(clamp(Ui.pref(api, "rp.delay", "5"), 5, 0, 600), 0, 600, 1));
        pollSec = new JSpinner(new SpinnerNumberModel(clamp(Ui.pref(api, "rp.poll", "60"), 60, 1, 900), 1, 900, 5));
        cap = new JSpinner(new SpinnerNumberModel(clamp(Ui.pref(api, "rp.cap", "10"), 10, 1, 50), 1, 50, 1));
        ownAccount = new JCheckBox("The account in the reset request is my own test account", false);
        ownAccount.setToolTipText("Required. Every variant sends a real email to the account named in the captured request; "
                + "ResetPoison never changes that identifier.");
        scopeOnly = new JCheckBox("Only test in-scope requests", Ui.prefBool(api, "rp.scope", true));
        reportIssues = new JCheckBox("Report CONFIRMED inputs as Burp issues", Ui.prefBool(api, "rp.issues", true));
        stats = new JLabel("Runs: 0 | Requests sent: 0 | Confirmed: 0");
        status = Ui.plainLabel("Idle");

        JButton save = Ui.button("Save settings", e -> saveSettings());
        JButton stop = Ui.button("Stop", e -> {
            generation.incrementAndGet();
            log("stop requested; the current run ends after its current step, queued runs are skipped.");
        });
        JButton defaults = Ui.button("Default inputs", e -> inputs.setText(Variant.DEFAULT_INPUTS));

        JLabel warn = new JLabel("<html><b>Each variant sends one real email</b> to the account in the captured request. "
                + "Use only a test account you own; the account identifier is replayed exactly as captured.</html>");

        JPanel left = Ui.stack(Ui.titled("Host inputs to test (one per line: header name, Host, absolute-uri, absolute-uri+host)",
                Ui.scroll(inputs)), Ui.row(defaults));
        JPanel right = Ui.stack(
                warn,
                Ui.row(ownAccount),
                Ui.field("Delay between requests (seconds): ", delaySec),
                Ui.field("Collaborator poll window after the last variant (seconds): ", pollSec),
                Ui.field("Maximum variants per run (emails): ", cap),
                Ui.row(scopeOnly, reportIssues),
                Ui.row(save, stop, stats),
                Ui.row(status));
        JPanel config = new JPanel(new GridLayout(1, 2, 8, 0));
        config.add(left);
        config.add(right);

        table = new ResultsTable(api,
                new String[]{"#", "Method", "URL", "Input", "Response", "Collaborator", "Verdict"},
                new Class<?>[]{Integer.class, String.class, String.class, String.class, String.class, String.class, String.class});
        table.persistIn("table");
        table.setReportTitle("ResetPoison — password reset link poisoning");
        table.setColumnWidths(45, 60, 380, 170, 90, 170, 260);

        boolean oob = collab != null;
        JPanel top = new JPanel(new BorderLayout());
        top.add(Ui.header("ResetPoison — password reset link poisoning, proven with Burp Collaborator",
                "Sends the reset request once per host input, each with its own Collaborator host. <b>CONFIRMED</b> = the "
                        + "emailed link pointed at that host and was fetched/resolved; <b>REFLECTED-ONLY</b> = the host only "
                        + "appears in the HTTP response."
                        + (oob ? "" : " <b>Collaborator is not available (Burp Community?): only REFLECTED-ONLY detection runs.</b>")),
                BorderLayout.NORTH);
        top.add(config, BorderLayout.CENTER);

        JPanel root = new JPanel(new BorderLayout());
        root.add(top, BorderLayout.NORTH);
        root.add(table, BorderLayout.CENTER);
        return root;
    }

    private void saveSettings() {
        Ui.savePref(api, "rp.inputs", inputs.getText());
        Ui.savePref(api, "rp.delay", String.valueOf(delaySec.getValue()));
        Ui.savePref(api, "rp.poll", String.valueOf(pollSec.getValue()));
        Ui.savePref(api, "rp.cap", String.valueOf(cap.getValue()));
        Ui.savePrefBool(api, "rp.scope", scopeOnly.isSelected());
        Ui.savePrefBool(api, "rp.issues", reportIssues.isSelected());
    }

    /** Must be called on the EDT. */
    private Settings snapshot() {
        saveSettings();
        return new Settings(Variant.parse(inputs.getText()), (Integer) cap.getValue(), (Integer) delaySec.getValue(),
                (Integer) pollSec.getValue(), ownAccount.isSelected(), scopeOnly.isSelected(), reportIssues.isSelected());
    }

    static int clamp(String s, int def, int lo, int hi) {
        int v;
        try {
            v = Integer.parseInt(s.trim());
        } catch (RuntimeException e) {
            v = def;
        }
        return Math.max(lo, Math.min(hi, v));
    }

    // ------------------------------------------------------------------ Collaborator

    private CollaboratorClient collaborator() {
        if (!collabTried) {
            collabTried = true;
            try {
                collab = api.collaborator().createClient();
            } catch (Throwable t) {
                collab = null;
                log("Burp Collaborator is not available (" + t.getMessage() + "): only REFLECTED-ONLY detection runs.");
            }
        }
        return collab;
    }

    /** A fresh host for one variant: a Collaborator payload, or a unique non-resolvable host without Collaborator. */
    private String[] newHost(CollaboratorClient c) {
        if (c != null) {
            CollaboratorPayload p = c.generatePayload();
            return new String[]{p.id().toString(), p.toString()};
        }
        String id = "rp" + Text.rand(14);
        return new String[]{id, id + ".resetpoison.invalid"};
    }

    /** Pulls new interactions into {@code hits}. Runs on the worker only. */
    private void poll(CollaboratorClient c, Hits hits) {
        if (c == null) return;
        try {
            for (Interaction i : c.getAllInteractions()) {
                String time;
                try {
                    time = i.timeStamp() == null ? "" : TIME.format(i.timeStamp());
                } catch (RuntimeException e) {
                    time = "";
                }
                hits.add(i.id().toString(), String.valueOf(i.type()), time);
            }
        } catch (Throwable t) {
            api.logging().logToError(NAME + ": Collaborator poll failed: " + t, t);
        }
    }

    // ------------------------------------------------------------------ engine

    private record Sent(Variant variant, String id, String host, HttpRequestResponse rr) {}

    private boolean stopped(int gen) {
        return gen != generation.get() || Thread.currentThread().isInterrupted();
    }

    /** Sleeps up to {@code ms} while polling; returns false when the run was stopped. */
    private boolean waitPolling(long ms, int gen, CollaboratorClient c, Hits hits) {
        long end = System.currentTimeMillis() + ms;
        while (System.currentTimeMillis() < end) {
            if (stopped(gen)) return false;
            Workers.sleep(Math.min(250, Math.max(1, end - System.currentTimeMillis())));
        }
        poll(c, hits);
        return !stopped(gen);
    }

    private HttpRequestResponse sendOnce(HttpRequest r) {
        // Exactly one attempt: a retry after a lost response would send a second email.
        HttpRequestResponse rr = Net.sendOnce(api.http(), r);
        requestsSent.incrementAndGet();
        updateStats();
        return rr;
    }

    /** Tests one reset request. Runs on the single worker thread. */
    void test(HttpRequestResponse base, Settings s, int gen) {
        HttpRequest req = base.request();
        try {
            if (stopped(gen)) return;
            runs.incrementAndGet();
            updateStats();
            if (!s.ownAccount()) {
                log("not run: tick \"The account in the reset request is my own test account\" first.");
                row(req, "(run)", base, null, Verdict.UNVERIFIABLE,
                        Verdict.UNVERIFIABLE.label + " · not run: confirm the account is your own test account", null);
                return;
            }
            if (s.scopeOnly() && !api.scope().isInScope(req.url())) {
                log("not run: " + req.url() + " is out of scope.");
                row(req, "(run)", base, null, Verdict.UNVERIFIABLE, Verdict.UNVERIFIABLE.label + " · out of scope", null);
                return;
            }
            if (s.variants().isEmpty()) {
                log("not run: no valid host inputs configured.");
                return;
            }
            if (!Verdict.resetLike(req.path()))
                log("note: " + req.path() + " does not look like a reset / invite / verification endpoint; testing anyway.");

            // 1. Control: unchanged replay must reproduce the captured success response.
            status("Control replay of " + req.url());
            HttpRequestResponse ctrl = sendOnce(req);
            boolean hasBase = Net.ok(base);
            String problem = Verdict.controlProblem(hasBase ? Net.status(base) : -1, Net.body(base), Net.status(ctrl), Net.body(ctrl));
            if (problem != null) {
                row(req, "(control)", ctrl, msgs(base, ctrl, null, null), Verdict.UNVERIFIABLE,
                        Verdict.UNVERIFIABLE.label + " · " + problem, null);
                status("Idle");
                return;
            }
            row(req, "(control)", ctrl, msgs(base, ctrl, null, null), null, "CONTROL OK", null);

            // 2. Variants, one at a time, each with its own host; delay between requests; hard cap.
            CollaboratorClient c = collaborator();
            boolean oob = c != null;
            Hits hits = new Hits();
            List<Sent> sent = new ArrayList<>();
            List<Variant> notSent = new ArrayList<>();
            for (Variant v : s.variants()) {
                if (sent.size() >= s.cap() || stopped(gen)) { notSent.add(v); continue; }
                status("Waiting " + s.delaySec() + " s before " + v.label());
                if (s.delaySec() > 0 && !waitPolling(s.delaySec() * 1000L, gen, c, hits)) { notSent.add(v); continue; }
                String[] h = newHost(c);
                status("Sending " + v.label() + " → " + h[1]);
                HttpRequestResponse rr = sendOnce(apply(req, v, h[1]));
                sent.add(new Sent(v, h[0], h[1], rr));
                poll(c, hits);
            }

            // 3. Poll window after the last variant (ends early once every variant has an interaction).
            if (oob && !sent.isEmpty()) {
                long end = System.currentTimeMillis() + s.pollSec() * 1000L;
                List<String> ids = new ArrayList<>();
                for (Sent x : sent) ids.add(x.id());
                while (System.currentTimeMillis() < end && !hits.all(ids) && !stopped(gen)) {
                    long left = Math.max(0, end - System.currentTimeMillis());
                    status("Polling Collaborator for " + sent.size() + " variant(s), " + (left / 1000) + " s left");
                    waitPolling(Math.min(POLL_INTERVAL_MS, left), gen, c, hits);
                }
                poll(c, hits);
            }

            // 4. Verdicts.
            for (Sent x : sent) {
                boolean interaction = hits.has(x.id());
                String raw = Net.ok(x.rr()) ? x.rr().response().toString() : "";
                boolean refl = Verdict.reflected(raw, x.host());
                Verdict v = Verdict.decide(interaction, oob, Net.status(x.rr()), refl);
                HttpRequestResponse marked = x.rr() == null ? null : Issues.mark(x.rr(), x.host(), x.host());
                String cell = v.label + (v == Verdict.CONFIRMED ? " · link host taken from " + x.variant().label() : "");
                row(req, x.variant().label(), x.rr(), msgs(base, ctrl, x.variant().label(), marked), v, cell,
                        oob ? hits.summary(x.id()) : "n/a (no Collaborator)");
                if (v.isFinding()) {
                    findings.incrementAndGet();
                    if (s.reportIssues()) report(req, x, hits.summary(x.id()), ctrl, marked);
                }
            }
            for (Variant v : notSent) {
                row(req, v.label(), null, msgs(base, ctrl, null, null), Verdict.NOT_SENT,
                        Verdict.NOT_SENT.label + (stopped(gen) ? " · run stopped" : " · per-run cap of " + s.cap() + " reached"), null);
            }
            updateStats();
            status("Idle");
        } catch (Throwable t) {
            log("error testing " + req.url() + ": " + t);
            api.logging().logToError(NAME + ": " + t, t);
            status("Idle");
        }
    }

    /** Builds the request for one variant. The body and every other header stay exactly as captured. */
    static HttpRequest apply(HttpRequest req, Variant v, String host) {
        return switch (v.kind()) {
            case HOST -> Net.setHeader(req, "Host", host);
            case HEADER -> Net.setHeader(req, v.header(), v.headerValue(host));
            case ABSOLUTE_URI -> req.withPath(Variant.absoluteTarget(req.httpService().secure(), host, req.path()));
            case ABSOLUTE_URI_HOST -> Net.setHeader(
                    req.withPath(Variant.absoluteTarget(req.httpService().secure(), authority(req), req.path())), "Host", host);
        };
    }

    private static String authority(HttpRequest req) {
        String h = req.headerValue("Host");
        if (h != null && !h.isBlank()) return h.trim();
        String o = Net.origin(req);
        return o.substring(o.indexOf("//") + 2);
    }

    private static LinkedHashMap<String, HttpRequestResponse> msgs(HttpRequestResponse base, HttpRequestResponse ctrl,
                                                                   String label, HttpRequestResponse variant) {
        LinkedHashMap<String, HttpRequestResponse> m = new LinkedHashMap<>();
        if (base != null) m.put("Captured request", base);
        if (ctrl != null) m.put("Control replay", ctrl);
        if (variant != null) m.put("Variant: " + label, variant);
        return m;
    }

    private void row(HttpRequest req, String input, HttpRequestResponse rr, LinkedHashMap<String, HttpRequestResponse> m,
                     Verdict v, String verdictCell, String collabCell) {
        Color color = v == Verdict.CONFIRMED ? ResultsTable.RED
                : v == Verdict.REFLECTED_ONLY ? ResultsTable.YELLOW
                : v == Verdict.UNVERIFIABLE ? ResultsTable.ORANGE : null;
        LinkedHashMap<String, HttpRequestResponse> messages = m != null ? m : new LinkedHashMap<>();
        if (m == null && rr != null) messages.put("Request", rr);
        table.add(new Object[]{
                counter.incrementAndGet(), req.method(), req.url(), input,
                Net.ok(rr) ? Net.status(rr) + " / " + Net.length(rr) : "—",
                collabCell == null ? "—" : collabCell,
                verdictCell}, color, messages);
    }

    private void report(HttpRequest req, Sent x, String interactions, HttpRequestResponse ctrl, HttpRequestResponse marked) {
        String detail = "The password-reset request <b>" + Text.html(req.method() + " " + req.url()) + "</b> was sent with "
                + Issues.code(x.variant().describe(x.host())) + ", where " + Issues.code(x.host())
                + " is a Burp Collaborator host used only for this input. Collaborator then received an interaction for "
                + "that host (" + Text.html(interactions) + ").<br><br>"
                + "Nothing in the HTTP exchange points at this host except the injected <b>" + Text.html(x.variant().label())
                + "</b> input, so the application built the link in the reset email from it: the delivered link pointed at "
                + "a host the tester controls, and following it disclosed the reset token to that host.<br><br>"
                + "An unchanged control replay was sent first and returned the same success response; every other host "
                + "input was tested separately with its own Collaborator host, so this finding is attributed to this input only.";
        try {
            api.siteMap().add(Issues.issue(
                    ISSUE_NAME,
                    detail,
                    "Build links in password-reset, invite, magic-link and verification emails from a configured canonical "
                            + "base URL, never from the Host header or from X-Forwarded-Host / Forwarded / similar request "
                            + "headers. If a reverse proxy must supply the host, accept it only from that proxy and validate it "
                            + "against an allow-list of the application's own hostnames.",
                    "Password reset poisoning lets an attacker request a reset for a victim's account while supplying their "
                            + "own host. The victim receives a genuine email whose link points to the attacker's server; when "
                            + "the link is clicked (or prefetched by a mail scanner) the reset token is sent to the attacker, "
                            + "who can then take over the account.",
                    marked != null ? marked : ctrl, AuditIssueSeverity.HIGH, AuditIssueConfidence.FIRM,
                    ctrl, marked));
        } catch (Exception e) {
            // Community edition: issues are unavailable; the table still shows the result.
        }
    }

    private void updateStats() {
        String t = "Runs: " + runs.get() + " | Requests sent: " + requestsSent.get() + " | Confirmed: " + findings.get();
        Ui.later(() -> { if (stats != null) stats.setText(t); });
    }

    private void status(String s) {
        Ui.later(() -> { if (status != null) status.setText(s); });
    }

    private void log(String s) {
        api.logging().logToOutput(NAME + ": " + s);
    }

    private final class Menu implements ContextMenuItemsProvider {
        @Override
        public List<Component> provideMenuItems(ContextMenuEvent event) {
            List<HttpRequestResponse> sel = new ArrayList<>(event.selectedRequestResponses());
            event.messageEditorRequestResponse().ifPresent(m -> sel.add(m.requestResponse()));
            List<HttpRequestResponse> reqs = new ArrayList<>();
            for (HttpRequestResponse rr : sel) if (rr != null && rr.request() != null) reqs.add(rr);
            if (reqs.isEmpty()) return List.of();
            JMenuItem item = new JMenuItem("ResetPoison: test this reset request" + (reqs.size() > 1 ? " (" + reqs.size() + ")" : ""));
            item.addActionListener(e -> {
                Settings s = snapshot();
                int gen = generation.get();
                for (HttpRequestResponse rr : reqs) Workers.run(api, pool, () -> test(rr, s, gen));
            });
            return List.of(item);
        }
    }
}
