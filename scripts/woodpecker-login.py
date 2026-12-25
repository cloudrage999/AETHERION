# Signs in to Woodpecker through the Gitea OAuth flow and prints a new Woodpecker API token.
# Test targets only: scripts/test-targets.sh woodpecker.
import http.cookiejar, urllib.request, urllib.parse, re, sys, json
GITEA, WP, USER, PW = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj), urllib.request.ProxyHandler({}))
def get(u): r = op.open(u); return r.geturl(), r.read().decode()
def post(u, d): r = op.open(u, urllib.parse.urlencode(d).encode()); return r.geturl(), r.read().decode()
u, body = get(GITEA + "/user/login")
csrf = re.search(r'name="_csrf" value="([^"]+)"', body).group(1)
post(GITEA + "/user/login", {"_csrf": csrf, "user_name": USER, "password": PW})
u, body = get(WP + "/authorize")
if "/login/oauth/authorize" in u or "grant" in body:
    m = lambda n: re.search(r'name="%s" value="([^"]*)"' % n, body)
    form = {k: m(k).group(1) for k in ["_csrf", "client_id", "state", "scope", "nonce", "redirect_uri"] if m(k)}
    form["granted"] = "true"
    u, body = post(GITEA + "/login/oauth/grant", form)
u, cfg = get(WP + "/web-config.js")
tok = re.search(r'WOODPECKER_CSRF = "([^"]+)"', cfg)
if not tok: print("no csrf; at", u, cfg[:300], file=sys.stderr); sys.exit(1)
req = urllib.request.Request(WP + "/api/user/token", method="POST", headers={"X-CSRF-TOKEN": tok.group(1)})
print(op.open(req).read().decode().strip())
