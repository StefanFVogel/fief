# Registrierungs-Funnel mit Tracking — Fief-Teil (SBMVP-1226)

Ticket: [SBMVP-1226](https://conexio-gmbh.atlassian.net/browse/SBMVP-1226) (Epic)
Stand: 2026-12-04

## Absicht

Ziel des Epics: messen, wie viele Besucher einer Werbekampagne sich registrieren und später ein Abo abschließen, und jede Registrierung der Kampagne zuordnen (Meta Ads, Google Ads, intern PostHog). Heute geht das nicht: Auf der Fief-Registrierungsseite läuft kein Tracking, Kampagnendaten gehen verloren, und der Ablauf endet in einer Sackgasse („Prüfe deinen Posteingang“) bzw. auf Fiefs Profilseite statt in der App. Außerdem ist die Einwilligung in E-Mail-Marketing heute Pflicht, muss aber freiwillig sein (Art. 7 Abs. 4 DSGVO).

## Abgrenzung

Dieses Dokument beschreibt nur den Fief-Teil des Epics: Tracking im Browser auf der Registrierungsseite, Danke-Seite, freiwillige Marketing-Checkbox, Weiterleitung in die App. Kampagnen-Attribution und Server-Events gehören zur StockBuddy-App, Landingpage und Cookie-Banner zu Marketing; beide werden außerhalb dieses Repos gebaut.

## Entscheidungen (mit Stefan abgestimmt)

- **Fief bleibt das Anmeldesystem.** Kein Umstieg auf einen anderen Anbieter (kein US-Anbieter; Fief wird im Fork selbst betrieben).
- **Kein Login ohne Passwort / kein Magic Link.** Der Ablauf bleibt zweistufig: Schritt 1 E-Mail + rechtliche Pflichtfelder → „Anlegen“; Schritt 2 Passwort setzen über den Link in der Mail. „Weiter mit Google“ bleibt.
- **Das Formular bleibt auf der Fief-Seite** (nicht auf der Landingpage). Der Button der Landingpage führt über die App in die Fief-Registrierung (`/authorize` der App-Client-Konfiguration → Registrieren).
- **Kampagnendaten laufen nicht durch Fief.** Fief liest, speichert und reicht keine UTM-Parameter oder Klick-IDs weiter; das läuft außerhalb von Fief über ein Cookie auf `.stock-buddy.com`.
- **„Lead“ (Formular abgeschickt) wird nur aus dem Browser gesendet**, nicht zusätzlich vom Server. Zu diesem Zeitpunkt existiert noch kein Nutzer; ein Server-Event würde eine Meta-/Google-Anbindung in Fief erfordern (neue Funktion, außerhalb des Fork-Scopes). Folge: Das Akzeptanzkriterium „Lead im Events Manager dedupliziert“ entfällt; Leads von Nutzern mit Werbeblocker fehlen in Meta.
- **Ein Cookie-Banner wird eingeführt** (bisher gibt es keins; die Fief-Benutzerfelder sind keine Cookie-Einwilligung, weil Besucher beim Laden der Tags noch nicht registriert sind). Das Banner gehört zur Landingpage (Marketing), wird selbst gehostet (z. B. orestbida/cookieconsent), speichert die Wahl für `.stock-buddy.com` und unterstützt Google Consent Mode v2. Fief bindet dasselbe Skript nur ein.
- **Weiterleitung in die App:** Wenn nach dem Passwort-Setzen bzw. der E-Mail-Bestätigung keine Login-Session besteht (Mail-Link in anderem Browser/Mail-App geöffnet), leitet Fief auf `tenant.application_url` weiter statt auf seine Profilseite — sofern gesetzt. Stefan hat das als Anpassung im Login-Scope freigegeben.

## Voraussetzungen

- Landingpage, App und Fief laufen unter `stock-buddy.com` (Fief: `fief.stock-buddy.com`). Sonst sieht Fief die Banner-Einwilligung nicht.
- Das Banner (Marketing) existiert und stellt eine Abfrage der Einwilligung je Kategorie bereit („Statistik“, „Marketing“) sowie ein Ereignis bei Änderung.
- Browser-Tags laden nur nach Einwilligung.

## Ziele

1. Auf den Fief-Seiten Registrierung (Schritt 1) und Danke-Seite laden Meta-Pixel, Google-Tag (GA4 + Ads) und PostHog — jeweils nur nach passender Einwilligung im Banner.
2. Browser-Events aus der Event-Spezifikation des Tickets:

   | # | Auslöser in Fief | PostHog | Meta | Google |
   |---|---|---|---|---|
   | 2 | Erstes Feld im Registrierungsformular fokussiert | `signup_form_started` | – | – |
   | 3 | Danke-Seite nach erfolgreichem Absenden von Schritt 1 wird angezeigt | `signup_submitted` | `Lead` | `generate_lead` + Ads-Conversion „Lead“ |

   Zusätzlich je Seitenaufruf die Standard-Seitenaufrufe der Tags (PageView / page_view), soweit die Tags sie ohnehin senden.
3. Danke-Seite statt Sackgasse nach Schritt 1: klare Aussage, dass eine Mail unterwegs ist, Button „Postfach öffnen“, kurzer Ausblick auf die App. Der Text verrät weiterhin nicht, ob die E-Mail schon registriert ist (bestehendes Verhalten beibehalten).
4. Marketing-Einwilligung im Registrierungsformular freiwillig und nicht vorausgewählt (Konfiguration im Fief-Admin, siehe unten).
5. Nach Schritt 2 landet der Nutzer in der App, auch wenn der Mail-Link in einem anderen Browser geöffnet wurde.

## Nicht-Ziele

- Kein Magic Link, kein optionales Passwort.
- Keine neuen API-Endpunkte in Fief (kein Signup-Endpunkt, kein CORS für die Landingpage).
- Keine serverseitigen Tracking-Events aus Fief (kein Meta CAPI, keine Google Ads API, kein Measurement Protocol).
- Kein Speichern von Kampagnendaten in Fief.
- Kein eigenes Cookie-Banner in Fief.
- Alles außerhalb von Fief (App, Landingpage, Banner, Kampagnen-Setup).

## Anti-Ziele (wäre ein Fehlschlag, auch wenn es technisch läuft)

- Tags laden oder setzen Cookies, bevor die Einwilligung vorliegt.
- Die Danke-Seite verrät, ob ein Konto zur E-Mail existiert.
- Tracking-IDs oder Tokens stehen im Code oder im Git-Repository.
- Der Diff greift über Templates, Einstellungen, Übersetzungen und die eine Weiterleitung hinaus in Fief ein (Fork-Regel: minimaler Diff zum Upstream).
- Ohne gesetzte Tracking-Konfiguration verhält sich Fief anders als heute (z. B. Fehler, leere Skript-Tags mit Netzwerkzugriffen).

## Umsetzung im Fief-Fork

### 1. Konfiguration (Umgebungsvariablen)

Neue optionale Einstellungen in `fief/settings_class.py` (`Settings`), Benennung wie die vorhandenen Felder (ohne Präfix, z. B. `FIEF_DOMAIN` → `fief_domain`):

| Einstellung | Bedeutung |
|---|---|
| `consent_script_url` | URL des Banner-Skripts (Marketing). Ohne Wert lädt **kein** Tag. |
| `meta_pixel_id` | Meta-Pixel-ID (laut Ticket `1333770954486708`, aber nur per Umgebung setzen) |
| `google_tag_id` | GA4-Measurement-ID bzw. Google-Tag-ID |
| `google_ads_lead_conversion` | Ads-Conversion-Ziel für „Lead“ (`AW-…/…`) |
| `posthog_api_key`, `posthog_host` | PostHog-Projekt-Key und Host |

Jede fehlende ID schaltet nur das zugehörige Tag ab. Die Werte werden nur an die Auth-Templates übergeben (z. B. über `get_base_context` in `fief/dependencies/auth.py` oder als Jinja-Global — Wahl dem Umsetzer überlassen, Hauptsache minimaler Diff).

### 2. Tracking-Einbindung in den Auth-Templates

- In `fief/templates/auth/base.html` einen Block bzw. ein Include für Tracking einfügen, der Banner-Skript und Tags einbindet, wenn `consent_script_url` gesetzt ist.
- Nur auf den Registrierungsseiten aktiv (Schritt 1 inkl. Danke-Zustand). Login, Passwort-Reset, Profil-Dashboard bekommen keine Tags.
- Tags laden erst, wenn das Banner die Kategorie meldet: Meta-Pixel und Google-Ads-Teil bei „Marketing“; GA4 und PostHog bei „Statistik“. Google Consent Mode v2 mit Default `denied` und Update über das Banner-Ereignis.
- Event 2 per JS-Listener auf das erste `focusin` im Registrierungsformular (einmal pro Seitenaufruf).
- Event 3 beim Rendern der Danke-Seite.
- „Weiter mit Google“: Neue Google-Nutzer landen ebenfalls auf `register.html`, im Zustand `finalize=True` (Pflichtfelder AGB/18+ ausfüllen, siehe `fief/apps/auth/routers/oauth.py` und `register.py`). Dort gilt:
  - Event 2 (`signup_form_started`) feuert auch auf dem Finalize-Formular.
  - Stimmt die E-Mail mit der Google-Adresse überein, legt Fief den Nutzer sofort an und leitet weiter; es gibt keine Danke-Seite und **in Fief keinen Lead**. Der Lead für diesen Weg kommt nicht aus Fief.
  - Wird die E-Mail geändert oder liefert Google keine, erscheint die Danke-Seite, und der Lead feuert dort im Browser wie beim normalen Weg.
- Doppelte Leads durch Neuladen der Danke-Seite (POST-Antwort) oder durch rate-limitierte Absendungen werden in Kauf genommen; kein Umbau auf Post/Redirect/Get, um den Diff klein zu halten. *(Entscheidung des Designers)*
- Browser-Events enthalten **keine personenbezogenen Daten**: kein Meta Advanced Matching, kein PostHog-`identify` mit E-Mail in Fief. Kann nach Freigabe durch den Datenschutzbeauftragten ergänzt werden. *(Entscheidung des Designers)*
- Banner-Schnittstelle: Gebaut wird gegen die API von orestbida/cookieconsent v3 (`CookieConsent.acceptedCategory()`, Ereignisse `cc:onConsent` / `cc:onChange`, Kategorien `analytics` und `marketing`). Fief setzt per Inline-Skript vor dem Google-Tag den Consent-Mode-Default auf `denied`; das Banner-Skript bringt seine Konfiguration selbst mit und zeigt sich auch auf `fief.stock-buddy.com`, wenn noch keine Wahl gespeichert ist. Wählt Marketing ein anderes Banner, muss nur diese Anbindung angepasst werden. *(Entscheidung des Designers, mit Marketing abzustimmen)*
- Inline-Skripte bleiben mit der bestehenden CSP (`frame-ancestors 'self'` in `fief/middlewares/security_headers.py`) vereinbar; keine CSP-Änderung nötig.

### 3. Danke-Seite

- Heute rendert `register` nach dem Absenden dasselbe Formular mit grüner Erfolgsmeldung (`success` in `fief/templates/auth/layout.html`). Neu: Wenn `success` gesetzt ist, zeigt `fief/templates/auth/register.html` statt des Formulars den Danke-Inhalt.
- Inhalt: Überschrift, Hinweis auf die Mail (inkl. bisherigem Satz „Falls du schon ein Konto hast, melde dich an“ und Login-Link), Button „Postfach öffnen“, kurzer Ausblick auf die App.
- „Postfach öffnen“: Link zum Webmail-Anbieter abhängig von der Domain der eingegebenen E-Mail (Gmail, Outlook/Hotmail/Live, GMX, Web.de, T-Online). Bei anderen Domains kein Button.
- Texte formuliert der Umsetzer auf Deutsch (Marketing passt später an); als gettext-Strings mit `hatch run translations.update` / `translations.compile`.

### 4. Marketing-Einwilligung freiwillig (Konfiguration, kein Code)

Im Fief-Admin das Benutzerfeld für die E-Mail-Marketing-Einwilligung auf „nicht erforderlich“ und Default „aus“ stellen. Die Pflicht-Checkbox(en) für AGB/Datenschutz/18+ bleiben. Im Deployment-Hinweis des PRs dokumentieren.

### 5. Weiterleitung in die App

In `fief/apps/auth/routers/auth.py` nur in `verify_email_request`, Zweig `user.email_verified` (ca. Zeile 230): Wenn keine `login_session` besteht und `tenant.application_url` gesetzt ist, dorthin weiterleiten; sonst wie bisher auf `auth.dashboard:profile`. Das reicht für neue Registrierungen: `confirm_registration` setzt `email_verified = True` (`fief/services/registration_flow.py`), und `register:confirm` leitet auf `verify_email_request` weiter. `verify_email` (Code-Eingabe für unbestätigte Adressen) bleibt unverändert, um den Diff klein zu halten. Im Fief-Admin für den StockBuddy-Tenant die Anwendungs-URL setzen. Die App erkennt die bestehende Fief-Sitzung beim nächsten `/authorize` und meldet den Nutzer ohne Passworteingabe an.

## Tests

- `hatch run lint-check` und `hatch run test` grün.
- Neue Tests für: Weiterleitung auf `application_url` (mit/ohne Login-Session, mit/ohne gesetzte URL); Danke-Zustand der Registrierungsseite (Passwort- und OAuth-Weg); Tracking-Einbindung nur bei gesetzter Konfiguration und nur auf Registrierungsseiten; Lead-Snippet nur im Danke-Zustand.
- Manuell (aus dem Ticket-Testplan, soweit Fief betroffen): Meta Events Manager → Test Events (Lead), Google Tag Assistant, PostHog Live Events; Banner ablehnen → keine Requests an `facebook.com/tr` oder `googleads`.

## Dem Umsetzer überlassen

- Genaue Stelle der Konfigurationsübergabe an die Templates.
- Ob Tracking als eigenes Template-Include oder Block in `base.html` umgesetzt wird.
- Gestaltung der Danke-Seite im bestehenden Tailwind-Stil.

## Offen (außerhalb Fief, blockiert Abnahme)

- Domain der Landingpage (muss unter `stock-buddy.com` liegen).
- Cookie-Banner (Marketing) inkl. Schnittstelle zur Einwilligungsabfrage.
- GA4-/Ads-IDs und PostHog-Key.
- Positivliste im Meta-Pixel um `stock-buddy.com` und Landingpage-Domain ergänzen.
