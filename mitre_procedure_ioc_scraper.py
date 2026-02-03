import requests
from bs4 import BeautifulSoup
import iocextract
import time
import json
import re

def extract_procedure_references(technique_url):
    """
    Scrapes MITRE page and finds which reference numbers are cited 
    in the Procedure Examples section
    """
    print(f"Analyzing MITRE page: {technique_url}\n")
    
    try:
        headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        }
        response = requests.get(technique_url, headers=headers, timeout=10)
        response.raise_for_status()
        
        soup = BeautifulSoup(response.text, 'html.parser')
        
        # Find the Procedure Examples section
        procedure_section = None
        
        for heading in soup.find_all(['h2', 'h3']):
            if 'Procedure Examples' in heading.get_text():
                procedure_section = heading
                break
        
        if not procedure_section:
            print("Could not find 'Procedure Examples' section")
            return set(), {}
        
        print("✓ Found 'Procedure Examples' section")
        
        # Get the table after the Procedure Examples heading
        table = procedure_section.find_next('table')
        
        if not table:
            print("Could not find Procedure Examples table")
            return set(), {}
        
        # Extract all reference citations from the table
        cited_refs = set()
        
        for sup in table.find_all('sup'):
            ref_link = sup.find('a')
            if ref_link:
                ref_text = ref_link.get_text().strip('[]')
                try:
                    ref_num = int(ref_text)
                    cited_refs.add(ref_num)
                except ValueError:
                    continue
        
        # Alternative: also look for bracketed numbers in text
        table_text = table.get_text()
        bracket_refs = re.findall(r'\[(\d+)\]', table_text)
        for ref in bracket_refs:
            cited_refs.add(int(ref))
        
        print(f"✓ Found {len(cited_refs)} unique references cited in Procedure Examples")
        print(f"  Reference numbers: {sorted(cited_refs)}\n")
        
        # Now find ALL references and map them
        ref_mapping = {}
        refs_without_urls = []
        
        references_section = None
        for heading in soup.find_all(['h2', 'h3']):
            if heading.get_text().strip() == 'References':
                references_section = heading
                break
        
        if not references_section:
            print("Could not find References section")
            return cited_refs, {}
        
        # IMPROVED: Find all reference entries more reliably
        # Look for the references container
        ref_container = references_section.find_next(['ol', 'div'])
        
        if not ref_container:
            print("Could not find references container")
            return cited_refs, {}
        
        # Get ALL list items - not just direct children
        all_list_items = ref_container.find_all('li')
        
        print(f"DEBUG: Found {len(all_list_items)} total reference entries in HTML")
        
        # Process each reference
        for idx, li in enumerate(all_list_items, start=1):
            # Only process if this reference number was cited in Procedure Examples
            if idx in cited_refs:
                # Find external URL in this reference
                found_url = False
                
                for link in li.find_all('a', href=True):
                    href = link['href']
                    
                    # Only keep external URLs (not MITRE internal)
                    if href.startswith('http') and 'attack.mitre.org' not in href:
                        ref_mapping[idx] = {
                            'url': href,
                            'text': li.get_text()[:100] + '...'
                        }
                        found_url = True
                        break  # Take first external URL
                
                if not found_url:
                    refs_without_urls.append(idx)
        
        print(f"✓ Mapped {len(ref_mapping)} reference URLs")
        
        if refs_without_urls:
            print(f"⚠ {len(refs_without_urls)} references have no external URL:")
            print(f"  Missing: {sorted(refs_without_urls)}")
        
        # Show which cited refs we successfully mapped
        mapped_refs = sorted(ref_mapping.keys())
        print(f"\n✓ Successfully mapped references: {mapped_refs[:10]}...")
        if len(mapped_refs) > 10:
            print(f"  ... and {len(mapped_refs) - 10} more")
        
        print()
        
        return cited_refs, ref_mapping
        
    except Exception as e:
        print(f"Error analyzing MITRE page: {e}")
        import traceback
        traceback.print_exc()
        return set(), {}

def extract_iocs_from_url(url):
    """Extract IOCs from a given URL"""
    try:
        print(f"  Fetching: {url[:70]}...")
        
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
        
        # Remove duplicates
        ips = list(set(ips))
        md5s = list(set(md5s))
        sha1s = list(set(sha1s))
        sha256s = list(set(sha256s))
        emails = list(set(emails))
        
        # Filter out noise
        ips = [ip for ip in ips if not any(ip.startswith(prefix) for prefix in [
            '127.', '192.168.', '10.', '0.0.0.0', '255.255.255.255',
            '172.16.', '172.17.', '172.18.', '172.19.', '172.20.',
            '172.21.', '172.22.', '172.23.', '172.24.', '172.25.',
            '172.26.', '172.27.', '172.28.', '172.29.', '172.30.', '172.31.'
        ])]
        
        emails = [email for email in emails if not any(domain in email.lower() 
                  for domain in ['@mitre.org', '@example.com', '@test.com', 
                                '@noreply', '@google.com', '@microsoft.com'])]
        
        total_iocs = len(ips) + len(md5s) + len(sha1s) + len(sha256s) + len(emails)
        
        if total_iocs > 0:
            print(f"  ✓ Found {total_iocs} IOCs", end="")
            print(f" (IPs:{len(ips)} MD5:{len(md5s)} SHA1:{len(sha1s)} SHA256:{len(sha256s)} Emails:{len(emails)})")
            
            return {
                'url': url,
                'ips': ips,
                'md5': md5s,
                'sha1': sha1s,
                'sha256': sha256s,
                'emails': emails
            }
        else:
            print(f"  ✗ No IOCs found")
            return None
            
    except requests.exceptions.Timeout:
        print(f"  ✗ Timeout")
        return None
    except Exception as e:
        print(f"  ✗ Error: {str(e)[:50]}")
        return None

def save_results_to_json(results, filename='procedure_iocs.json'):
    """Save extracted IOCs to JSON file"""
    with open(filename, 'w') as f:
        json.dump(results, f, indent=2)
    print(f"\n✓ Results saved to {filename}")

def main():
    print("="*80)
    print("MITRE ATT&CK Procedure Examples IOC Extractor")
    print("="*80)
    print("This tool extracts IOCs only from references cited in Procedure Examples\n")
    
    # Get MITRE technique URL
    technique_url = input("Enter MITRE ATT&CK technique URL: ").strip()
    
    if not technique_url:
        technique_url = "https://attack.mitre.org/techniques/T1059/"
        print(f"Using default: {technique_url}")
    
    print("\n" + "="*80)
    print("STEP 1: Analyzing Procedure Examples section")
    print("="*80)
    
    # Step 1: Extract which references are cited
    cited_refs, ref_mapping = extract_procedure_references(technique_url)
    
    if not ref_mapping:
        print("\nNo valid references found. Exiting.")
        return
    
    print("References to scrape:")
    for ref_num in sorted(ref_mapping.keys())[:10]:
        print(f"  [{ref_num}] {ref_mapping[ref_num]['text'][:80]}...")
    if len(ref_mapping) > 10:
        print(f"  ... and {len(ref_mapping) - 10} more")
    
    print("\n" + "="*80)
    print("STEP 2: Extracting IOCs from cited references")
    print("="*80)
    
    # Step 2: Extract IOCs from each cited reference
    all_results = []
    
    for i, (ref_num, ref_info) in enumerate(sorted(ref_mapping.items()), 1):
        print(f"\n[{i}/{len(ref_mapping)}] Reference #{ref_num}:")
        
        result = extract_iocs_from_url(ref_info['url'])
        if result:
            result['reference_number'] = ref_num
            result['reference_text'] = ref_info['text']
            all_results.append(result)
        
        # Be polite - add delay
        if i < len(ref_mapping):
            time.sleep(2)
    
    # Step 3: Summary
    print("\n" + "="*80)
    print("SUMMARY")
    print("="*80)
    print(f"Procedure Examples references found: {len(cited_refs)}")
    print(f"References successfully scraped: {len(ref_mapping)}")
    print(f"References containing IOCs: {len(all_results)}")
    
    if all_results:
        total_ips = sum(len(r['ips']) for r in all_results)
        total_md5s = sum(len(r['md5']) for r in all_results)
        total_sha1s = sum(len(r['sha1']) for r in all_results)
        total_sha256s = sum(len(r['sha256']) for r in all_results)
        total_emails = sum(len(r['emails']) for r in all_results)
        
        print(f"\nTotal IOCs extracted:")
        print(f"  • IP Addresses:  {total_ips}")
        print(f"  • MD5 Hashes:    {total_md5s}")
        print(f"  • SHA1 Hashes:   {total_sha1s}")
        print(f"  • SHA256 Hashes: {total_sha256s}")
        print(f"  • Email Addresses: {total_emails}")
        print(f"  • TOTAL:         {total_ips + total_md5s + total_sha1s + total_sha256s + total_emails}")
        
        save_results_to_json(all_results)
        
    else:
        print("\n⚠ No IOCs found in any of the cited references.")
    
    print("\n" + "="*80)
    print("✓ Complete!")
    print("="*80)

if __name__ == "__main__":
    main()