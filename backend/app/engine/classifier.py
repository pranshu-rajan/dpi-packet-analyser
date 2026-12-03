from __future__ import annotations

from app.engine.types import AppType

# Ordered domain-matching rules:
# More specific / child brands (YouTube) are evaluated before parent brands (Google).
# Patterns use domain-boundary checks to prevent false positives like "t.co" inside "netflix.com".
_EXACT_OR_SUBDOMAIN_DOMAINS: tuple[tuple[tuple[str, ...], AppType], ...] = (
    (("t.co", "x.com", "twitter.com", "twimg.com"), AppType.TWITTER),
    (("youtu.be", "ytimg.com", "yt3.ggpht.com", "youtube.com"), AppType.YOUTUBE),
    (("fb.com", "fbcdn.net", "fbsbx.com", "facebook.com", "meta.com"), AppType.FACEBOOK),
    (("instagram.com", "cdninstagram.com"), AppType.INSTAGRAM),
    (("wa.me", "whatsapp.com", "whatsapp.net"), AppType.WHATSAPP),
    (("t.me", "telegram.org", "telegram.me"), AppType.TELEGRAM),
    (("scdn.co", "spotify.com"), AppType.SPOTIFY),
    (("zoom.us", "zoom.com"), AppType.ZOOM),
    (("discord.com", "discordapp.com", "discord.gg"), AppType.DISCORD),
    (("github.com", "githubusercontent.com", "github.io"), AppType.GITHUB),
    (("netflix.com", "nflxvideo.net", "nflximg.net"), AppType.NETFLIX),
    (("tiktok.com", "tiktokcdn.com", "musical.ly", "bytedance.com"), AppType.TIKTOK),
    (("microsoft.com", "msn.com", "live.com", "outlook.com", "azure.com", "office.com", "bing.com"), AppType.MICROSOFT),
    (("apple.com", "icloud.com", "mzstatic.com", "itunes.apple.com"), AppType.APPLE),
    (("amazon.com", "amazonaws.com", "cloudfront.net"), AppType.AMAZON),
    (("cloudflare.com", "cloudflare.net"), AppType.CLOUDFLARE),
    (("google.com", "googleapis.com", "gstatic.com", "ggpht.com", "gvt1.com"), AppType.GOOGLE),
)

_KEYWORD_DOMAINS: tuple[tuple[tuple[str, ...], AppType], ...] = (
    (("youtube", "ytimg", "youtu.be", "yt3.ggpht"), AppType.YOUTUBE),
    (("instagram", "cdninstagram"), AppType.INSTAGRAM),
    (("whatsapp",), AppType.WHATSAPP),
    (("facebook", "fbcdn", "fbsbx"), AppType.FACEBOOK),
    (("twitter", "twimg"), AppType.TWITTER),
    (("netflix", "nflxvideo", "nflximg"), AppType.NETFLIX),
    (("tiktok", "tiktokcdn", "musical.ly", "bytedance"), AppType.TIKTOK),
    (("telegram",), AppType.TELEGRAM),
    (("spotify",), AppType.SPOTIFY),
    (("discord",), AppType.DISCORD),
    (("github",), AppType.GITHUB),
    (("cloudflare", "cf-"), AppType.CLOUDFLARE),
    (("microsoft", "outlook", "office", "azure"), AppType.MICROSOFT),
    (("apple", "icloud", "mzstatic", "itunes"), AppType.APPLE),
    (("amazon", "amazonaws", "cloudfront"), AppType.AMAZON),
    (("google", "gstatic", "googleapis", "ggpht", "gvt1"), AppType.GOOGLE),
    (("zoom",), AppType.ZOOM),
)


def _matches_domain_suffix(host: str, suffix: str) -> bool:
    return host == suffix or host.endswith("." + suffix)


def sni_to_app_type(sni: str) -> AppType:
    """
    Maps a TLS SNI, HTTP Host, or DNS domain name to a normalized AppType.
    Uses domain-boundary checks first, then safe keyword checks, defaulting to HTTPS.
    """
    if not sni:
        return AppType.UNKNOWN

    host = sni.strip().lower().rstrip(".")
    # Strip optional port (e.g. Host: example.com:8080)
    if ":" in host:
        host = host.split(":", 1)[0]

    for suffixes, app in _EXACT_OR_SUBDOMAIN_DOMAINS:
        for suffix in suffixes:
            if _matches_domain_suffix(host, suffix):
                return app

    for keywords, app in _KEYWORD_DOMAINS:
        for kw in keywords:
            if kw in host:
                return app

    return AppType.HTTPS
