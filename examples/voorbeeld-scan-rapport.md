# Security scan rapport — http://127.0.0.1:8899/

- Scan ID: 3
- Status: done
- Gestart: 1797341567.863324
- Pagina's gecrawld: 5
- Rate limit: 10.0 req/s

## Samenvatting per ernst

| Ernst | Aantal |
|---|---|
| Kritiek | 3 |
| Hoog | 4 |
| Middel | 8 |
| Laag | 3 |
| Info | 2 |

## Findings

### [Kritiek] Git-repository bloodgesteld

- **Plugin:** exposed_files
- **URL:** http://127.0.0.1:8899/.git/HEAD
- **Evidence:** HTTP 200, 21 bytes
- **Remediation:** Verwijder de .git-map uit de webroot of blokkeer toegang via de webserver.

### [Kritiek] Omgevingsvariabelen-bestand bloodgesteld

- **Plugin:** exposed_files
- **URL:** http://127.0.0.1:8899/.env
- **Evidence:** HTTP 200, 38 bytes
- **Remediation:** Verplaats .env buiten de webroot en blokkeer het pad; draai gelekte secrets onmiddellijk opnieuw.

### [Kritiek] Mogelijke SQL-injectie (error-based) in parameter 'q'

- **Plugin:** sqli_error
- **URL:** http://127.0.0.1:8899/search?q=shoes
- **Parameter:** q
- **Evidence:** Enkele quote leverde een database-fout op met match 'sqlite error' (HTTP 500).
- **Remediation:** Gebruik geparameteriseerde queries (prepared statements); valideer en escape input nooit via string-concatenatie.

### [Hoog] Verouderde JS-library gedetecteerd: jQuery 1.7.2

- **Plugin:** fingerprint
- **URL:** http://127.0.0.1:8899/
- **Evidence:** jquery-1.7.2
- **Remediation:** Update jQuery naar de nieuwste stabiele versie.

### [Hoog] Gereflecteerde XSS in parameter 'id'

- **Plugin:** reflected_xss
- **URL:** http://127.0.0.1:8899/product?id=1
- **Parameter:** id
- **Evidence:** Marker 'xss55b61febae3c' reflecteert ongecodeerd in de response (HTTP 200).
- **Remediation:** Encodeer alle user input bij output (context-aware) en stel een strikte CSP in.

### [Hoog] Gereflecteerde XSS in parameter 'q'

- **Plugin:** reflected_xss
- **URL:** http://127.0.0.1:8899/search?q=shoes
- **Parameter:** q
- **Evidence:** Marker 'xss55b61febae3c' reflecteert ongecodeerd in de response (HTTP 500).
- **Remediation:** Encodeer alle user input bij output (context-aware) en stel een strikte CSP in.

### [Hoog] Ontbrekende security header: strict-transport-security

- **Plugin:** security_headers
- **URL:** http://127.0.0.1:8899/
- **Evidence:** Header 'strict-transport-security' niet aanwezig in response.
- **Remediation:** Voeg 'Strict-Transport-Security: max-age=31536000; includeSubDomains' toe (alleen via HTTPS).

### [Middel] Pagina kan worden inge frame (clickjacking-risico)

- **Plugin:** clickjacking
- **URL:** http://127.0.0.1:8899/
- **Evidence:** Geen X-Frame-Options en geen CSP frame-ancestors aanwezig.
- **Remediation:** Stel 'X-Frame-Options: DENY/SAMEORIGIN' en/of 'Content-Security-Policy: frame-ancestors ...' in.

### [Middel] Pagina kan worden inge frame (clickjacking-risico)

- **Plugin:** clickjacking
- **URL:** http://127.0.0.1:8899/product?id=1
- **Evidence:** Geen X-Frame-Options en geen CSP frame-ancestors aanwezig.
- **Remediation:** Stel 'X-Frame-Options: DENY/SAMEORIGIN' en/of 'Content-Security-Policy: frame-ancestors ...' in.

### [Middel] Pagina kan worden inge frame (clickjacking-risico)

- **Plugin:** clickjacking
- **URL:** http://127.0.0.1:8899/search?q=shoes
- **Evidence:** Geen X-Frame-Options en geen CSP frame-ancestors aanwezig.
- **Remediation:** Stel 'X-Frame-Options: DENY/SAMEORIGIN' en/of 'Content-Security-Policy: frame-ancestors ...' in.

### [Middel] Pagina kan worden inge frame (clickjacking-risico)

- **Plugin:** clickjacking
- **URL:** http://127.0.0.1:8899/go?url=/
- **Evidence:** Geen X-Frame-Options en geen CSP frame-ancestors aanwezig.
- **Remediation:** Stel 'X-Frame-Options: DENY/SAMEORIGIN' en/of 'Content-Security-Policy: frame-ancestors ...' in.

### [Middel] Pagina kan worden inge frame (clickjacking-risico)

- **Plugin:** clickjacking
- **URL:** http://127.0.0.1:8899/login
- **Evidence:** Geen X-Frame-Options en geen CSP frame-ancestors aanwezig.
- **Remediation:** Stel 'X-Frame-Options: DENY/SAMEORIGIN' en/of 'Content-Security-Policy: frame-ancestors ...' in.

### [Middel] Open redirect in parameter 'url'

- **Plugin:** open_redirect
- **URL:** http://127.0.0.1:8899/go?url=/
- **Parameter:** url
- **Evidence:** HTTP 302 -> Location: https://example.com/898bca0656e0d195
- **Remediation:** Valideer redirect-doelen tegen een allowlist van interne paden; gebruik relatieve paden.

### [Middel] Ontbrekende security header: content-security-policy

- **Plugin:** security_headers
- **URL:** http://127.0.0.1:8899/
- **Evidence:** Header 'content-security-policy' niet aanwezig in response.
- **Remediation:** Stel een Content-Security-Policy header in om XSS en data-injectie te beperken.

### [Middel] Ontbrekende security header: x-frame-options

- **Plugin:** security_headers
- **URL:** http://127.0.0.1:8899/
- **Evidence:** Header 'x-frame-options' niet aanwezig in response.
- **Remediation:** Stel 'X-Frame-Options: DENY' of 'SAMEORIGIN' in om clickjacking te voorkomen.

### [Laag] Server header lekt technologie: uvicorn

- **Plugin:** fingerprint
- **URL:** http://127.0.0.1:8899/
- **Evidence:** Server: uvicorn
- **Remediation:** Verwijder of generaliseer de Server-header (bijv. server_tokens Off in nginx).

### [Laag] Ontbrekende security header: x-content-type-options

- **Plugin:** security_headers
- **URL:** http://127.0.0.1:8899/
- **Evidence:** Header 'x-content-type-options' niet aanwezig in response.
- **Remediation:** Stel 'X-Content-Type-Options: nosniff' in.

### [Laag] Ontbrekende security header: referrer-policy

- **Plugin:** security_headers
- **URL:** http://127.0.0.1:8899/
- **Evidence:** Header 'referrer-policy' niet aanwezig in response.
- **Remediation:** Stel een 'Referrer-Policy' header in (bijv. 'strict-origin-when-cross-origin').

### [Info] robots.txt aanwezig

- **Plugin:** exposed_files
- **URL:** http://127.0.0.1:8899/robots.txt
- **Evidence:** HTTP 200, 31 bytes
- **Remediation:** Controleer of robots.txt geen gevoelige paden lekt; dit is informatief, geen zwakte op zich.

### [Info] TLS-check niet uitvoerbaar

- **Plugin:** tls_check
- **URL:** http://127.0.0.1:8899/
- **Evidence:** [Errno 111] Connection refused
- **Remediation:** Controleer handmatig de TLS-configuratie van het doel.
