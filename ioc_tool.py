import iocextract
import sys
import requests
import os

def main():
    if len(sys.argv) < 2:
        print("Usage: python ioc_tool.py <file_or_url>")
        print("Examples:")
        print("  python ioc_tool.py threat_report.txt")
        print("  python ioc_tool.py https://example.com/report")
        sys.exit(1)
    
    input_source = sys.argv[1]
    
    # Check if it's a URL or file
    if input_source.startswith('http://') or input_source.startswith('https://'):
        # It's a URL
        try:
            print(f"Fetching content from URL: {input_source}\n")
            response = requests.get(input_source, timeout=10)
            response.raise_for_status()
            text = response.text
        except requests.exceptions.RequestException as e:
            print(f"Error fetching URL: {e}")
            sys.exit(1)
    else:
        # It's a file
        try:
            if not os.path.exists(input_source):
                print(f"Error: File '{input_source}' not found")
                sys.exit(1)
            
            print(f"Reading from file: {input_source}\n")
            with open(input_source, 'r', encoding='utf-8') as f:
                text = f.read()
        except Exception as e:
            print(f"Error reading file: {e}")
            sys.exit(1)
    
    print("=" * 50)
    
    # Extract IOCs (same as before)
    urls = list(iocextract.extract_urls(text, refang=True))
    print(f"\n=== URLs ({len(urls)} found) ===")
    for url in urls:
        print(f"  {url}")
    
    ipv4s = list(iocextract.extract_ipv4s(text, refang=True))
    print(f"\n=== IPv4 Addresses ({len(ipv4s)} found) ===")
    for ip in ipv4s:
        print(f"  {ip}")
    
    emails = list(iocextract.extract_emails(text, refang=True))
    print(f"\n=== Email Addresses ({len(emails)} found) ===")
    for email in emails:
        print(f"  {email}")
    
    md5s = list(iocextract.extract_md5_hashes(text))
    print(f"\n=== MD5 Hashes ({len(md5s)} found) ===")
    for hash_val in md5s:
        print(f"  {hash_val}")
    
    sha1s = list(iocextract.extract_sha1_hashes(text))
    print(f"\n=== SHA-1 Hashes ({len(sha1s)} found) ===")
    for hash_val in sha1s:
        print(f"  {hash_val}")
    
    sha256s = list(iocextract.extract_sha256_hashes(text))
    print(f"\n=== SHA-256 Hashes ({len(sha256s)} found) ===")
    for hash_val in sha256s:
        print(f"  {hash_val}")
    
    total = len(urls) + len(ipv4s) + len(emails) + len(md5s) + len(sha1s) + len(sha256s)
    print("\n" + "=" * 50)
    print(f"Total IOCs extracted: {total}")

if __name__ == "__main__":
    main()