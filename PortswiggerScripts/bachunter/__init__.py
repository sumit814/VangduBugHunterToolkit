"""bachunter — Broken Access Control hunter + PortSwigger lab solver."""
import warnings

# BeautifulSoup emits XMLParsedAsHTMLWarning when we feed it an XML body
# (sitemaps, XML APIs) through the HTML parser. That's intentional — we parse
# everything uniformly as HTML — so silence the cosmetic warning.
try:
    from bs4 import XMLParsedAsHTMLWarning
    warnings.filterwarnings("ignore", category=XMLParsedAsHTMLWarning)
except Exception:
    pass
