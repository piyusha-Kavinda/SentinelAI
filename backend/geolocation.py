
"""
SentinelAI V4.2
Automatic IP Geolocation Engine

Features:
- Offline IP geolocation
- Public and private IP identification
- Country, city and region identification
- Latitude and longitude
- ASN and network organization
- SQLite caching
- Error handling
"""

import ipaddress
import json
import sqlite3
import time

from pathlib import Path
from functools import lru_cache

import geoip2.database
from geoip2.errors import AddressNotFoundError


# ==========================================
# DATABASE CONFIGURATION
# ==========================================

ROOT = Path(__file__).resolve().parents[1]

GEO_DIR = ROOT / "data" / "geoip"

CITY_DB = GEO_DIR / "GeoLite2-City.mmdb"

ASN_DB = GEO_DIR / "GeoLite2-ASN.mmdb"

CACHE_DB = ROOT / "backend" / "geo_cache.db"

# Cache results for seven days
CACHE_TTL = 7 * 24 * 60 * 60


# ==========================================
# LOAD GEOLOCATION DATABASES
# ==========================================

@lru_cache(maxsize=2)
def get_reader(path):

    return geoip2.database.Reader(str(path))


# ==========================================
# DEFAULT GEOLOCATION RESPONSE
# ==========================================

def empty_result(ip, ip_type, status):

    return {
        "ip": ip,
        "ip_type": ip_type,
        "country": None,
        "country_code": None,
        "city": None,
        "region": None,
        "latitude": None,
        "longitude": None,
        "isp": None,
        "organization": None,
        "asn": None,
        "accuracy_radius_km": None,
        "status": status
    }


# ==========================================
# INITIALIZE SQLITE CACHE
# ==========================================

def initialize_cache():

    with sqlite3.connect(CACHE_DB) as db:

        db.execute("""
            CREATE TABLE IF NOT EXISTS geo_cache (
                ip TEXT PRIMARY KEY,
                result TEXT NOT NULL,
                updated REAL NOT NULL
            )
        """)


# ==========================================
# READ CACHED GEOLOCATION
# ==========================================

def read_cache(ip):

    initialize_cache()

    with sqlite3.connect(CACHE_DB) as db:

        row = db.execute(
            """
            SELECT result, updated
            FROM geo_cache
            WHERE ip = ?
            """,
            (ip,)
        ).fetchone()

    if row is None:
        return None

    result, updated = row

    if time.time() - updated > CACHE_TTL:
        return None

    return json.loads(result)


# ==========================================
# SAVE GEOLOCATION TO CACHE
# ==========================================

def save_cache(ip, result):

    initialize_cache()

    with sqlite3.connect(CACHE_DB) as db:

        db.execute(
            """
            INSERT OR REPLACE INTO geo_cache
            (ip, result, updated)
            VALUES (?, ?, ?)
            """,
            (
                ip,
                json.dumps(result),
                time.time()
            )
        )

        # Remove expired records

        db.execute(
            """
            DELETE FROM geo_cache
            WHERE updated < ?
            """,
            (time.time() - CACHE_TTL,)
        )

        # Keep a maximum of 20,000 records

        db.execute("""
            DELETE FROM geo_cache
            WHERE ip IN (
                SELECT ip FROM geo_cache
                ORDER BY updated DESC
                LIMIT -1 OFFSET 20000
            )
        """)


# ==========================================
# MAIN IP GEOLOCATION FUNCTION
# ==========================================

def lookup_ip(ip):

    # Validate IP address

    try:

        address = ipaddress.ip_address(ip)

    except ValueError:

        return empty_result(
            str(ip),
            "Invalid",
            "Invalid IP address"
        )

    ip = str(address)

    # Identify loopback addresses

    if address.is_loopback:

        return empty_result(
            ip,
            "Loopback",
            "Local computer"
        )

    # Identify multicast addresses

    if address.is_multicast:

        return empty_result(
            ip,
            "Multicast",
            "Not geolocatable"
        )

    # Identify private and reserved addresses

    if not address.is_global:

        return empty_result(
            ip,
            "Non-public",
            "Local or reserved network"
        )

    # Initialize public IP response

    result = empty_result(
        ip,
        "Public",
        "Unavailable"
    )

    # Check whether databases exist

    if not CITY_DB.exists() or not ASN_DB.exists():

        result["status"] = (
            "Geolocation databases missing"
        )

        return result

    # Check SQLite cache

    try:

        cached = read_cache(ip)

        if cached is not None:
            return cached

    except sqlite3.Error:
        pass

    found = False
    lookup_failed = False

    # ======================================
    # CITY DATABASE LOOKUP
    # ======================================

    try:

        reader = get_reader(CITY_DB)

        response = reader.city(ip)

        result.update({

            "country":
                response.country.name,

            "country_code":
                response.country.iso_code,

            "city":
                response.city.name,

            "region":
                response.subdivisions.most_specific.name,

            "latitude":
                response.location.latitude,

            "longitude":
                response.location.longitude,

            "accuracy_radius_km":
                response.location.accuracy_radius

        })

        found = True

    except AddressNotFoundError:
        pass

    except Exception:
        lookup_failed = True

    # ======================================
    # ASN DATABASE LOOKUP
    # ======================================

    try:

        reader = get_reader(ASN_DB)

        response = reader.asn(ip)

        result.update({

            "asn":
                response.autonomous_system_number,

            "organization":
                response.autonomous_system_organization

        })

        found = True

    except AddressNotFoundError:
        pass

    except Exception:
        lookup_failed = True

    # ======================================
    # FINAL LOOKUP STATUS
    # ======================================

    if lookup_failed:

        result["status"] = (
            "Partial lookup"
            if found
            else "Lookup error"
        )

    elif found:

        result["status"] = "Located"

    else:

        result["status"] = "Address not found"

    # Save successful results to cache

    if not lookup_failed:

        try:

            save_cache(ip, result)

        except sqlite3.Error:
            pass

    return result


# ==========================================
# INDEPENDENT ENGINE TEST
# ==========================================

if __name__ == "__main__":

    test_ips = [
        "8.8.8.8",
        "1.1.1.1",
        "192.168.1.10",
        "127.0.0.1"
    ]

    print("=" * 50)
    print("SentinelAI V4.2 Geolocation Engine")
    print("=" * 50)

    for ip in test_ips:

        print(f"\nLooking up IP: {ip}")

        result = lookup_ip(ip)

        print(json.dumps(result, indent=4))

    print("\nGeolocation test completed.")
