import requests
from bs4 import BeautifulSoup
import iocextract
import time
import json

def scrape_mitre_references(technique_url):
    """
    Scrapes a MITRE ATT&CK technique page and extracts all reference URLs
    """
    print(f"Scraping MITRE page: {technique_url}\n")
    
    try:
        headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        }
        response = requests.get(technique_url, headers=headers, timeout=10)
        response.raise_for_status()
        
        soup = BeautifulSoup(response.text, 'html.parser')
        
        # Find all reference links
        reference_links = []
        
        # MITRE references are usually in a section with class or in ordered lists
        # Look for all links that are external (not mitre.org)
        all_links = soup.find_all('a', href=True)
        
        for link in all_links:
            href = link['href']
            # Keep only external links (not MITRE internal)
            if href.startswith('http') and 'attack.mitre.org' not in href:
                # Avoid duplicates
                if href not in reference_links:
                    reference_links.append(href)
        
        print(f"Found {len(reference_links)} reference URLs\n")
        return reference_links
        
    except Exception as e:
        print(f"Error scraping MITRE page: {e}")
        return []

def extract_iocs_from_url(url):
    """
    Extract IOCs from a given URL
    """
    try:
        print(f"\nProcessing: {url}")
        
        headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        }
        response = requests.get(url, headers=headers, timeout=15)
        response.raise_for_status()
        text = response.text
        
        # Extract IOCs
        ips = list(iocextract.extract_ipv4s(text, refang=True))
        md5s = list(iocextract.extract_md5_hashes(text))
        sha1s = list(iocextract.extract_sha1_hashes(text))
        sha256s = list(iocextract.extract_sha256_hashes(text))
        emails = list(iocextract.extract_emails(text, refang=True))
        
        # Remove duplicates and filter noise
        ips = list(set(ips))
        md5s = list(set(md5s))
        sha1s = list(set(sha1s))
        sha256s = list(set(sha256s))
        emails = list(set(emails))
        
        # Filter out private/localhost IPs
        ips = [ip for ip in ips if not ip.startswith(('127.', '192.168.', '10.', '172.16.', '172.17.', '172.18.', '172.19.', '172.20.', '172.21.', '172.22.', '172.23.', '172.24.', '172.25.', '172.26.', '172.27.', '172.28.', '172.29.', '172.30.', '172.31.', '0.0.0.0', '255.255.255.255'))]
        
        # Filter out common non-IOC emails (authors, etc)
        emails = [email for email in emails if not any(domain in email.lower() for domain in ['@mitre.org', '@example.com', '@test.com'])]
        
        total_iocs = len(ips) + len(md5s) + len(sha1s) + len(sha256s) + len(emails)
        
        if total_iocs > 0:
            print(f"  ✓ Found {total_iocs} IOCs")
            print(f"    - IPs: {len(ips)}")
            print(f"    - MD5: {len(md5s)}")
            print(f"    - SHA1: {len(sha1s)}")
            print(f"    - SHA256: {len(sha256s)}")
            print(f"    - Emails: {len(emails)}")
            
            # Show sample IOCs
            if ips:
                print(f"\n    Sample IPs:")
                for ip in ips[:3]:
                    print(f"      • {ip}")
            
            if md5s:
                print(f"\n    Sample MD5:")
                for h in md5s[:2]:
                    print(f"      • {h}")
            
            return {
                'url': url,
                'ips': ips,
                'md5': md5s,
                'sha1': sha1s,
                'sha256': sha256s,
                'emails': emails
            }
        else:
            print("  ✗ No IOCs found")
            return None
            
    except requests.exceptions.Timeout:
        print(f"  ✗ Timeout - skipping")
        return None
    except requests.exceptions.RequestException as e:
        print(f"  ✗ Error: {str(e)[:50]}...")
        return None
    except Exception as e:
        print(f"  ✗ Unexpected error: {str(e)[:50]}...")
        return None

def save_results_to_json(results, filename='iocs_extracted.json'):
    """Save extracted IOCs to JSON file"""
    with open(filename, 'w') as f:
        json.dump(results, f, indent=2)
    print(f"\n✓ Results saved to {filename}")

def main():
    print("="*70)
    print("MITRE ATT&CK IOC Extractor")
    print("="*70)
    
    # Get MITRE technique URL from user
    technique_url = input("\nEnter MITRE ATT&CK technique URL: ").strip()
    
    if not technique_url:
        # Default to the one you showed
        technique_url = "https://attack.mitre.org/techniques/T1059/"
        print(f"Using default: {technique_url}")
    
    # Ask how many references to process
    try:
        max_refs = int(input("\nHow many references to process? (default 10): ") or "10")
    except:
        max_refs = 10
    
    print("\n" + "="*70)
    print("STEP 1: Scraping MITRE page for references")
    print("="*70)
    
    # Step 1: Get reference URLs from MITRE
    reference_urls = scrape_mitre_references(technique_url)
    
    if not reference_urls:
        print("No references found. Exiting.")
        return
    
    print(f"\nWill process first {min(max_refs, len(reference_urls))} references")
    
    print("\n" + "="*70)
    print("STEP 2: Extracting IOCs from each reference")
    print("="*70)
    
    # Step 2: Extract IOCs from each reference
    all_results = []
    
    for i, url in enumerate(reference_urls[:max_refs], 1):
        print(f"\n[{i}/{min(max_refs, len(reference_urls))}]", end=" ")
        
        result = extract_iocs_from_url(url)
        if result:
            all_results.append(result)
        
        # Be polite - don't hammer servers
        if i < min(max_refs, len(reference_urls)):
            time.sleep(2)
    
    # Step 3: Summary
    print("\n" + "="*70)
    print("SUMMARY")
    print("="*70)
    print(f"References processed: {min(max_refs, len(reference_urls))}")
    print(f"References with IOCs: {len(all_results)}")
    
    if all_results:
        total_ips = sum(len(r['ips']) for r in all_results)
        total_md5s = sum(len(r['md5']) for r in all_results)
        total_sha1s = sum(len(r['sha1']) for r in all_results)
        total_sha256s = sum(len(r['sha256']) for r in all_results)
        total_emails = sum(len(r['emails']) for r in all_results)
        
        print(f"\nTotal IOCs extracted:")
        print(f"  • IP Addresses: {total_ips}")
        print(f"  • MD5 Hashes: {total_md5s}")
        print(f"  • SHA1 Hashes: {total_sha1s}")
        print(f"  • SHA256 Hashes: {total_sha256s}")
        print(f"  • Email Addresses: {total_emails}")
        print(f"  • TOTAL: {total_ips + total_md5s + total_sha1s + total_sha256s + total_emails}")
        
        # Save to file
        save_results_to_json(all_results)
        
        print("\n" + "="*70)
        print("All IOCs by source:")
        print("="*70)
        for result in all_results:
            print(f"\n{result['url']}")
            if result['ips']:
                print(f"  IPs: {', '.join(result['ips'][:5])}")
            if result['md5']:
                print(f"  MD5: {result['md5'][0][:20]}...")
    else:
        print("\nNo IOCs found in any references.")
    
    print("\n" + "="*70)
    print("Complete!")
    print("="*70)

if __name__ == "__main__":
    main()