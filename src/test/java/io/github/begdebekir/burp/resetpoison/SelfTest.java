package io.github.begdebekir.burp.resetpoison;

import io.github.begdebekir.burp.test.T;

import java.util.List;

/** Offline unit tests of the pure logic: input parsing, variant values, verdicts, control check, reflection,
 *  interaction bookkeeping. Request-level behaviour (Collaborator, delays, cap) is covered by the end-to-end test. */
public final class SelfTest {

    public static void main(String[] args) {
        // ---- input parsing
        List<Variant> def = Variant.parse(Variant.DEFAULT_INPUTS);
        T.eq("default inputs: nine variants", 9, def.size());
        T.eq("X-Forwarded-Host is tested first", "X-Forwarded-Host", def.get(0).label());
        T.eq("Host token is the HOST kind", Variant.Kind.HOST, def.get(1).kind());
        T.check("absolute-uri token parsed", def.stream().anyMatch(v -> v.kind() == Variant.Kind.ABSOLUTE_URI));
        T.check("absolute-uri+host token parsed", def.stream().anyMatch(v -> v.kind() == Variant.Kind.ABSOLUTE_URI_HOST));

        List<Variant> p = Variant.parse("# comment\n\nX-Forwarded-Host:\nx-forwarded-host\nhost\nHOST\nbad header!\nX-Host\n");
        T.eq("comments, blanks, duplicates and invalid names dropped", 3, p.size());
        T.eq("trailing colon stripped", "X-Forwarded-Host", p.get(0).header());
        T.eq("host token case-insensitive", Variant.Kind.HOST, p.get(1).kind());
        T.eq("order kept", "X-Host", p.get(2).label());
        T.check("null text = no variants", Variant.parse(null).isEmpty());

        // ---- variant values
        Variant fwd = new Variant(Variant.Kind.HEADER, "Forwarded");
        T.eq("Forwarded uses host= parameter", "host=abc.oast.test", fwd.headerValue("abc.oast.test"));
        Variant xfh = new Variant(Variant.Kind.HEADER, "X-Forwarded-Host");
        T.eq("X-Forwarded-Host value is the bare host", "abc.oast.test", xfh.headerValue("abc.oast.test"));
        T.check("describe names the header and host", xfh.describe("h.x").equals("X-Forwarded-Host: h.x"));
        T.eq("HOST label", "Host", new Variant(Variant.Kind.HOST, null).label());

        T.eq("absolute target http", "http://h.x/reset?a=1", Variant.absoluteTarget(false, "h.x", "/reset?a=1"));
        T.eq("absolute target https", "https://h.x:8443/", Variant.absoluteTarget(true, "h.x:8443", ""));
        T.eq("absolute target adds leading slash", "http://h.x/r", Variant.absoluteTarget(false, "h.x", "r"));
        T.eq("absolute target replaces an existing absolute authority", "http://new.x/p",
                Variant.absoluteTarget(false, "new.x", "http://old.x/p"));

        // ---- verdicts
        T.eq("interaction = CONFIRMED", Verdict.CONFIRMED, Verdict.decide(true, true, 200, false));
        T.eq("interaction wins over an error status", Verdict.CONFIRMED, Verdict.decide(true, true, 500, false));
        T.eq("non-success = REJECTED", Verdict.REJECTED, Verdict.decide(false, true, 400, true));
        T.eq("no response = REJECTED", Verdict.REJECTED, Verdict.decide(false, true, -1, false));
        T.eq("reflection without interaction = REFLECTED-ONLY", Verdict.REFLECTED_ONLY, Verdict.decide(false, true, 200, true));
        T.eq("nothing = NO EFFECT", Verdict.NO_EFFECT, Verdict.decide(false, true, 302, false));
        T.eq("no Collaborator = NOT PROVEN", Verdict.NOT_PROVEN, Verdict.decide(false, false, 200, false));
        T.eq("no Collaborator, reflected = REFLECTED-ONLY", Verdict.REFLECTED_ONLY, Verdict.decide(false, false, 200, true));
        T.check("only CONFIRMED is a finding", Verdict.CONFIRMED.isFinding() && !Verdict.REFLECTED_ONLY.isFinding()
                && !Verdict.NO_EFFECT.isFinding() && !Verdict.NOT_PROVEN.isFinding() && !Verdict.REJECTED.isFinding()
                && !Verdict.UNVERIFIABLE.isFinding() && !Verdict.NOT_SENT.isFinding());
        T.check("3xx counts as success", Verdict.success(302));
        T.check("4xx is not success", !Verdict.success(429));

        // ---- control check
        String ok = "<p>If the account exists, we have sent a reset link.</p>";
        T.check("identical control is fine", Verdict.controlProblem(200, ok, 200, ok) == null);
        T.check("control without a captured response only needs success", Verdict.controlProblem(-1, "", 200, ok) == null);
        T.check("control with a different status is a problem", Verdict.controlProblem(200, ok, 302, ok) != null);
        T.check("control with an error is a problem", Verdict.controlProblem(-1, "", 429, "slow down") != null);
        T.check("control with no response is a problem", Verdict.controlProblem(200, ok, -1, "") != null);
        T.check("control with a different page is a problem",
                Verdict.controlProblem(200, ok, 200, "<h1>Invalid CSRF token, please reload the form and try again later</h1>") != null);
        T.check("volatile tokens do not break the control",
                Verdict.controlProblem(200, ok + " id 1733912345", 200, ok + " id 1733998877") == null);

        // ---- reflection
        T.check("reflection is case-insensitive", Verdict.reflected("HTTP/1.1 200 OK\r\n\r\n<a href=//ABC.Oast.test/x>", "abc.oast.test"));
        T.check("no reflection", !Verdict.reflected("HTTP/1.1 200 OK\r\n\r\nhello", "abc.oast.test"));
        T.check("empty host never reflects", !Verdict.reflected("anything", ""));

        // ---- reset-like hint
        T.check("reset path recognised", Verdict.resetLike("/account/forgot-password"));
        T.check("invite path recognised", Verdict.resetLike("/api/team/invite"));
        T.check("magic link recognised", Verdict.resetLike("/auth/magic"));
        T.check("plain path not reset-like", !Verdict.resetLike("/api/products"));

        // ---- interaction bookkeeping
        Hits h = new Hits();
        T.check("no hit initially", !h.has("abc"));
        T.eq("summary without hits", "—", h.summary("abc"));
        h.add("ABC", "HTTP", "12:00:01");
        h.add("abc", "HTTP", "12:00:05");
        h.add("abc", "DNS", "12:00:00");
        T.check("ids are case-insensitive", h.has("abc") && h.has("AbC"));
        T.eq("first interaction per type kept", "HTTP at 12:00:01, DNS at 12:00:00", h.summary("abc"));
        T.check("all() needs every id", !h.all(List.of("abc", "def")));
        h.add("def", "SMTP", "");
        T.check("all() true when every id hit", h.all(List.of("abc", "def")));
        T.check("all() false for no ids", !h.all(List.of()));
        T.eq("summary without a time", "SMTP", h.summary("def"));

        // ---- settings clamp
        T.eq("clamp parses", 7, ResetPoisonExtension.clamp("7", 5, 0, 600));
        T.eq("clamp default on junk", 5, ResetPoisonExtension.clamp("x", 5, 0, 600));
        T.eq("clamp upper bound", 50, ResetPoisonExtension.clamp("999", 10, 1, 50));

        T.done();
    }
}
