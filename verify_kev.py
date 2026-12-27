from app.clients.kev import get_kev_catalog, extract_kev_ids
from pprint import pprint

catalog = get_kev_catalog()
kev_ids = extract_kev_ids(catalog)

print("Catalog records:", len(catalog))
print("Unique CVEs:", len(kev_ids))

pprint(catalog[0])

print("Log4Shell in KEV:", "CVE-2021-44228" in kev_ids)