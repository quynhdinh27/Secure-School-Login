"""
Script Python don gian de test 3 che do ket noi OpenLDAP:
  1. LDAP thuong (cong 389 - KHONG ma hoa -> Wireshark thay ro mat khau)
  2. LDAP + StartTLS (cong 389 - bat ma hoa TLS -> Wireshark chi thay du lieu ma hoa)
  3. LDAPS (cong 636 - ma hoa TLS ngay tu dau -> Wireshark chi thay du lieu ma hoa)

Yeu cau cai thu vien: pip install ldap3
Chay: python test_ldap_tls.py
"""

import os
import ssl
from ldap3 import Connection, Server, Tls, SIMPLE, SUBTREE

# Thong tin ket noi co ban
LDAP_HOST = "127.0.0.1"
BASE_DN = "dc=demo,dc=local"
TEST_USER_DN = "uid=admin,ou=users,dc=demo,dc=local"
TEST_PASSWORD = "admin123"

# Duong dan toi chung chi Root CA vua tao bang OpenSSL
CA_CERT_PATH = os.path.join(os.path.dirname(__file__), "certs", "ca.crt")


def test_plain_ldap():
    """1. Dang nhap bang LDAP thuong (cong 389, khong ma hoa)."""
    print("\n[1] Test LDAP thuong (port 389 - KHONG TLS)...")
    server = Server(LDAP_HOST, port=389, use_ssl=False)
    conn = Connection(server, user=TEST_USER_DN, password=TEST_PASSWORD, authentication=SIMPLE)

    if conn.bind():
        print(" -> Bind THANH CONG! (Canh bao: mat khau gui dang chu ro - cleartext)")
        conn.search(BASE_DN, "(uid=admin)", SUBTREE, attributes=["cn", "mail"])
        print(" -> Ket qua Search:", conn.entries)
        conn.unbind()
    else:
        print(" -> Bind THAT BAI:", conn.result)


def test_starttls():
    """2. Dang nhap bang LDAP + StartTLS (cong 389, nang cap len TLS)."""
    print("\n[2] Test LDAP + StartTLS (port 389 -> nang cap len TLS)...")
    tls_config = Tls(
        ca_certs_file=CA_CERT_PATH,
        validate=ssl.CERT_REQUIRED,
        version=ssl.PROTOCOL_TLS_CLIENT,
    )
    server = Server(LDAP_HOST, port=389, use_ssl=False, tls=tls_config)
    conn = Connection(server, user=TEST_USER_DN, password=TEST_PASSWORD, authentication=SIMPLE)

    conn.open()
    conn.start_tls()  # Gui lenh StartTLS (OID 1.3.6.1.4.1.1466.20037) truoc khi gui mat khau
    if conn.bind():
        print(" -> StartTLS + Bind THANH CONG! (Mat khau da duoc ma hoa bang TLS)")
        conn.search(BASE_DN, "(uid=admin)", SUBTREE, attributes=["cn", "mail"])
        print(" -> Ket qua Search:", conn.entries)
        conn.unbind()
    else:
        print(" -> Bind THAT BAI:", conn.result)


def test_ldaps():
    """3. Dang nhap bang LDAPS (cong 636, ma hoa TLS ngay tu dau)."""
    print("\n[3] Test LDAPS (port 636 - TLS ngay tu dau)...")
    tls_config = Tls(
        ca_certs_file=CA_CERT_PATH,
        validate=ssl.CERT_REQUIRED,
        version=ssl.PROTOCOL_TLS_CLIENT,
    )
    server = Server(LDAP_HOST, port=636, use_ssl=True, tls=tls_config)
    conn = Connection(server, user=TEST_USER_DN, password=TEST_PASSWORD, authentication=SIMPLE)

    if conn.bind():
        print(" -> LDAPS Bind THANH CONG! (Toan bo ket noi duoc ma hoa bang TLS)")
        conn.search(BASE_DN, "(uid=admin)", SUBTREE, attributes=["cn", "mail"])
        print(" -> Ket qua Search:", conn.entries)
        conn.unbind()
    else:
        print(" -> Bind THAT BAI:", conn.result)


if __name__ == "__main__":
    test_plain_ldap()
    test_starttls()
    test_ldaps()
