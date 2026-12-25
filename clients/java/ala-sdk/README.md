# ala-sdk (Java)

Connects Java software to ALA: SIEM and SOAR plug-ins, ticketing systems and message-bus bridges. It
has no dependencies and needs Java 21 or newer (tested with JDK 25).

## Build

```bash
./build.sh                                                        # Linux, macOS, Git Bash
powershell -ExecutionPolicy Bypass -File build.ps1                # Windows
```

Both compile, run the self-test and create `build/ala-sdk.jar`. Set `JAVA_HOME` if the `javac` on your
path is older.

## Read incidents and ask the orchestrator

```java
import ala.sdk.AlaClient;
import java.nio.file.Path;

try (AlaClient ala = AlaClient.builder("https://ala.example:8443")
        .tokenFile(Path.of("/etc/myapp/ala.token"))
        .build()) {
    ala.incidents("open", 20).forEach(System.out::println);
    System.out.println(ala.ask("what should I look at first?", null, "auto").get("answer"));

    // Live detections and incidents; reconnects by itself
    try (var live = ala.stream(e -> System.out.println(e.type() + " " + e.json()), Throwable::printStackTrace)) {
        Thread.sleep(60_000);
    }
}
```

A suggestion can be applied only with an explicit acknowledgement, like the checkbox in the console.
Show the user the suggestion's `reason` (why, pros and cons) first:

```java
ala.applySuggestion(id, AlaClient.Ack.I_READ_THE_REASON_PROS_AND_CONS, "checked with the server team");
```

## Receive ALA's webhooks safely

```java
WebhookVerifier hooks = new WebhookVerifier(secret);           // the "Signing secret" from the console
hooks.verify(request.getHeader("X-ALA-Timestamp"), request.getHeader("X-ALA-Signature"), rawBody);
```

`verify` throws `Rejected` for a wrong secret, a changed body, an old timestamp or a repeated
delivery. Verify the raw bytes before you parse them. Use one verifier for the whole process, because
it remembers recent deliveries.

Alerts are also signed one by one, so they can be checked long after delivery:

```java
var key = Signatures.publicKeyFromPem(ala.publicKeyPem());
boolean genuine = Signatures.verifyAlert(alert, key);
```

Fetch the public key once, over TLS, and store it. A key fetched together with the data proves nothing.

## Command line

```bash
export ALA_TOKEN=ala_...
java -jar build/ala-sdk.jar status     --url https://ala.example:8443
java -jar build/ala-sdk.jar incidents  --url https://ala.example:8443 --status open
java -jar build/ala-sdk.jar ask        --url https://ala.example:8443 "pipeline health"
java -jar build/ala-sdk.jar verify-alerts --key ala-public.pem alerts.ndjson
java -jar build/ala-sdk.jar webhook-receiver --port 9000 --secret-file hook.secret --key ala-public.pem
```

`webhook-receiver` is a working example, not a public server. It listens on this machine in plain
HTTP, and ALA delivers to `https://` only, so put a TLS reverse proxy in front of it.
