package io.github.begdebekir.burp.headerhavoc;

import io.github.begdebekir.burp.test.T;

import java.util.List;

public class SelfTest {
    public static void main(String[] args) {
        List<HavocLogic.OriginProbe> o = HavocLogic.origins("www.bank.com", true, "abc");
        T.check("7 origin probes for https", o.size() == 7);
        T.check("prefix probe uses apex", o.stream().anyMatch(p -> p.origin().equals("https://bank.com.hhabc-evil.example")));
        T.check("suffix probe", o.stream().anyMatch(p -> p.origin().equals("https://hhabcbank.com")));
        T.check("null probe", o.stream().anyMatch(p -> p.origin().equals("null")));
        T.eq("6 origin probes for http", 6, HavocLogic.origins("bank.com", false, "abc").size());

        HavocLogic.OriginProbe arb = o.get(0);
        HavocLogic.CorsResult reflectedCreds = HavocLogic.evaluate(arb.origin(), arb.origin(), "true");
        T.eq("reflected + credentials = HIGH", HavocLogic.Risk.HIGH, HavocLogic.risk(arb, reflectedCreds));
        T.eq("reflected without credentials = LOW", HavocLogic.Risk.LOW, HavocLogic.risk(arb, HavocLogic.evaluate(arb.origin(), arb.origin(), null)));
        T.eq("not reflected = NONE", HavocLogic.Risk.NONE, HavocLogic.risk(arb, HavocLogic.evaluate(arb.origin(), "https://bank.com", "true")));
        T.check("wildcard detected", HavocLogic.evaluate(arb.origin(), "*", null).wildcard());

        String c = "hhzz11.example";
        T.eq("9 host probes", 9, HavocLogic.hostProbes("bank.com", c).size());
        List<String> w = HavocLogic.reflections("HTTP/1.1 302 Found\r\nLocation: https://hhzz11.example/login\r\n\r\n", c);
        T.check("Location reflection", w.contains("header Location"));
        w = HavocLogic.reflections("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<script src=\"https://hhzz11.example/app.js\"></script>", c);
        T.check("script src reflection", w.contains("body URL (link/script/form)"));
        w = HavocLogic.reflections("HTTP/1.1 200 OK\r\n\r\n<p>Welcome to hhzz11.example</p>", c);
        T.check("plain body reflection", w.contains("body"));
        w = HavocLogic.reflections("HTTP/1.1 200 OK\r\n\r\n<a href=\"https://bank.com:hhzz11-example/\">x</a>", c);
        T.check("port-injection (dashed) reflection", !w.isEmpty());
        T.check("no reflection", HavocLogic.reflections("HTTP/1.1 200 OK\r\n\r\nhello", c).isEmpty());

        T.check("cacheable via Age", HavocLogic.cacheable("HTTP/1.1 200 OK\r\nAge: 30\r\n"));
        T.check("cacheable via X-Cache", HavocLogic.cacheable("HTTP/1.1 200 OK\r\nX-Cache: HIT\r\n"));
        T.check("private is not cacheable", !HavocLogic.cacheable("HTTP/1.1 200 OK\r\nCache-Control: private\r\nX-Cache: MISS\r\n"));
        T.check("reset path", HavocLogic.resetLike("/account/forgot-password"));
        T.check("normal path", !HavocLogic.resetLike("/products/1"));
        List<HavocLogic.OriginProbe> tr = HavocLogic.origins("api.bank.com", true, "abc", java.util.Arrays.asList("https://app.bank.com", null, "garbage"));
        T.check("trusted front-end origin gets its own prefix probe", tr.stream().anyMatch(p -> p.origin().equals("https://app.bank.com.hhabc-evil.example") && p.label().contains("trusted origin app.bank.com")));
        T.check("trusted front-end origin gets suffix probe", tr.stream().anyMatch(p -> p.origin().equals("https://hhabcapp.bank.com")));
        T.eq("garbage/null trusted origins ignored", HavocLogic.origins("api.bank.com", true, "abc").size() * 2 - 2, tr.size());
        T.eq("same host as trusted origin not duplicated", HavocLogic.origins("api.bank.com", true, "abc").size(), HavocLogic.origins("api.bank.com", true, "abc", List.of("https://api.bank.com/x")).size());
        T.done();
    }
}
