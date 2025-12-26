#!/usr/bin/env python3
"""
Web Application Vulnerability Scanner
Author: <Urvish Kharate>
Internship Task 2 - CODTECH
Deliverable: A Python-based scanner using requests and BeautifulSoup.
"""

import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse, parse_qs, urlencode, urlunparse

# Standard SQL error signatures for detection
SQL_ERRORS = [
    "you have an error in your sql syntax",
    "warning: mysql",
    "unclosed quotation mark",
    "quoted string not properly terminated",
    "pg_query",
    "sqlstate"
]

# Basic payloads for testing
SQL_PAYLOAD = "' OR '1'='1"
XSS_PAYLOAD = "<script>alert('XSS')</script>"

def get_all_forms(url):
    """Uses BeautifulSoup to find all form elements on a page."""
    try:
        response = requests.get(url, timeout=5)
        soup = BeautifulSoup(response.content, "html.parser")
        return soup.find_all("form")
    except Exception as e:
        print(f"[!] Error retrieving forms: {e}")
        return []

def get_form_details(form):
    """Extracts action, method, and input fields from a form."""
    details = {}
    action = form.attrs.get("action")
    method = form.attrs.get("method", "get").lower()
    inputs = []
    for input_tag in form.find_all("input"):
        input_type = input_tag.attrs.get("type", "text")
        input_name = input_tag.attrs.get("name")
        inputs.append({"type": input_type, "name": input_name})
    details["action"] = action
    details["method"] = method
    details["inputs"] = inputs
    return details

def scan_sql_injection(url):
    """Checks for SQL Injection in URL parameters."""
    print(f"\n[+] Testing URL parameters for SQL Injection...")
    parsed = urlparse(url)
    params = parse_qs(parsed.query)
    if not params:
        print("[-] No GET parameters found.")
        return

    for param in params:
        test_params = params.copy()
        test_params[param] = SQL_PAYLOAD
        test_url = urlunparse(parsed._replace(query=urlencode(test_params, doseq=True)))
        
        content = requests.get(test_url).text.lower()
        for error in SQL_ERRORS:
            if error in content:
                print(f"[!] SQL Injection detected in parameter: {param}")
                return

def scan_xss_in_forms(url):
    """Uses BeautifulSoup to find forms and inject XSS payloads."""
    print(f"\n[+] Testing HTML forms for XSS...")
    forms = get_all_forms(url)
    for form in forms:
        details = get_form_details(form)
        target_url = urljoin(url, details["action"])
        data = {}
        for input_field in details["inputs"]:
            if input_field["type"] == "text" or input_field["type"] == "search":
                data[input_field["name"]] = XSS_PAYLOAD
            else:
                data[input_field["name"]] = "test"

        if details["method"] == "post":
            res = requests.post(target_url, data=data)
        else:
            res = requests.get(target_url, params=data)

        if XSS_PAYLOAD in res.text:
            print(f"[!] XSS vulnerability detected in form action: {details['action']}")

def main():
    print("=== CODTECH Task 2: Web Vulnerability Scanner ===")
    target = input("Enter target URL to scan: ").strip()
    
    if not target.startswith("http"):
        print("[!] Invalid URL. Include http:// or https://")
        return

    # Execute scanning modules 
    scan_sql_injection(target)
    scan_xss_in_forms(target)
    print("\n[+] Scan finished.")

if __name__ == "__main__":
    main()