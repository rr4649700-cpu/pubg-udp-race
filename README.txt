PUBG UDP RACE - ARM32 BUILD PACKAGE

This package only automates cross-compilation of udp_race.c into a static
32-bit ARM Linux executable. It does NOT make the prototype PUBG-ready.

Build using an iPhone/iPad:
1. Sign in to GitHub in Safari and create a NEW empty repository.
2. Upload udp_race.c, README.txt, and the folder .github/workflows/build-arm32.yml
   preserving that exact path.
3. Open the repository's Actions tab.
4. Select "Build UDP Race ARM32" and tap "Run workflow".
5. When it completes, open the run, scroll to Artifacts, and download
   udp-race-arm32. Unzip it in the Files app.

Important limitations:
- This is a lab prototype: one client, one outstanding UDP request.
- It expects Linux interfaces named as command-line arguments. The RouterOS
  container only has its veth interface; it cannot directly see RouterOS WAN
  interfaces radwan and lte1. Therefore do NOT run it on the router yet.
- Dual-WAN steering through RouterOS policy routing must be designed and tested
  before execution. Server acceptance of duplicated packets is not guaranteed.
- No transparent interception, PUBG protocol validation, or production safety.
