import requests
from bs4 import BeautifulSoup
import iocextract
import time
import json
import re

def extract_procedure_examples_with_references(technique_url):
    """
    Scrapes MITRE page and extracts Procedure Examples with their cited references
    Returns: List of {id, name, description, cited_references}
    """
    print(f"Analyzing: {technique_url}\n")
    
    try:
        headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        }
        response = requests.get(technique_url, headers=headers, timeout=10)
        response.raise_for_status()
        
        soup = BeautifulSoup(response.text, 'html.parser')
        
        # Find Procedure Examples section
        procedure_section = None
        for heading in soup.find_all(['h2', 'h3']):
            if 'Procedure Examples' in heading.get_text():
                procedure_section = heading
                break
        
        if not procedure_section:
            print("✗ No Procedure Examples section found")
            return [], {}
        
        print("✓ Found Procedure Examples section")
        
        # Get the table
        table = procedure_section.find_next('table')
        if not table:
            print("✗ No Procedure Examples table found")
            return [], {}
        
        procedure_examples = []
        all_cited_refs = set()
        
        # Parse each row in the table
        rows = table.find_all('tr')[1:]  # Skip header row
        
        for row in rows:
            cells = row.find_all('td')
            if len(cells) < 3:
                continue
            
            # Extract ID, Name, Description
            id_cell = cells[0]
            name_cell = cells[1]
            desc_cell = cells[2]
            
            example_id = id_cell.get_text().strip()
            example_name = name_cell.get_text().strip()
            example_description = desc_cell.get_text().strip()
            
            # Extract reference numbers cited in this row's description
            cited_refs = set()
            
            # Method 1: Find superscript reference links
            for sup in desc_cell.find_all('sup'):
                ref_link = sup.find('a')
                if ref_link:
                    ref_text = ref_link.get_text().strip('[]')
                    try:
                        ref_num = int(ref_text)
                        cited_refs.add(ref_num)
                        all_cited_refs.add(ref_num)
                    except ValueError:
                        continue
            
            # Method 2: Find bracketed numbers in text [4], [5]
            bracket_refs = re.findall(r'\[(\d+)\]', example_description)
            for ref in bracket_refs:
                ref_num = int(ref)
                cited_refs.add(ref_num)
                all_cited_refs.add(ref_num)
            
            if cited_refs:
                procedure_examples.append({
                    'id': example_id,
                    'name': example_name,
                    'description': example_description,
                    'cited_references': sorted(list(cited_refs))
                })
        
        print(f"✓ Found {len(procedure_examples)} procedure examples citing {len(all_cited_refs)} unique references\n")
        
        # Now map reference numbers to URLs
        ref_mapping = {}
        
        references_section = None
        for heading in soup.find_all(['h2', 'h3']):
            if heading.get_text().strip() == 'References':
                references_section = heading
                break
        
        if not references_section:
            print("✗ No References section found")
            return procedure_examples, {}
        
        ref_container = references_section.find_next(['ol', 'div'])
        if not ref_container:
            return procedure_examples, {}
        
        all_list_items = ref_container.find_all('li')
        
        for idx, li in enumerate(all_list_items, start=1):
            if idx in all_cited_refs:
                for link in li.find_all('a', href=True):
                    href = link['href']
                    if href.startswith('http') and 'attack.mitre.org' not in href:
                        ref_mapping[idx] = {
                            'url': href,
                            'text': li.get_text()[:150] + '...'
                        }
                        break
        
        print(f"✓ Mapped {len(ref_mapping)} reference URLs\n")
        
        return procedure_examples, ref_mapping
        
    except Exception as e:
        print(f"✗ Error: {e}")
        import traceback
        traceback.print_exc()
        return [], {}

def extract_iocs_from_url(url):
    """Extract IOCs from a given URL"""
    try:
        headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        }
        response = requests.get(url, headers=headers, timeout=15)
        response.raise_for_status()
        text = response.text
        
        # Extract IOCs
        ips = list(set(iocextract.extract_ipv4s(text, refang=True)))
        md5s = list(set(iocextract.extract_md5_hashes(text)))
        sha1s = list(set(iocextract.extract_sha1_hashes(text)))
        sha256s = list(set(iocextract.extract_sha256_hashes(text)))
        emails = list(set(iocextract.extract_emails(text, refang=True)))
        
        # Filter noise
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
            return {
                'ips': ips,
                'md5': md5s,
                'sha1': sha1s,
                'sha256': sha256s,
                'emails': emails
            }
        return None
            
    except:
        return None

def save_results_to_json(results, filename='organized_procedure_iocs.json'):
    """Save results to JSON file"""
    with open(filename, 'w') as f:
        json.dump(results, f, indent=2)
    print(f"\n✓ Results saved to {filename}")

def main():
    print("="*80)
    print("MITRE ATT&CK Procedure Examples IOC Extractor (Organized by ID)")
    print("="*80)
    print("This tool extracts IOCs organized by each Procedure Example ID/Name\n")
    
    # Get MITRE technique URL
    technique_url = input("Enter MITRE ATT&CK technique URL: ").strip()
    
    if not technique_url:
        technique_url = "https://attack.mitre.org/techniques/T1059/"
        print(f"Using default: {technique_url}")
    
    print("\n" + "="*80)
    print("STEP 1: Extracting Procedure Examples and References")
    print("="*80)
    
    # Extract procedure examples with their cited references
    procedure_examples, ref_mapping = extract_procedure_examples_with_references(technique_url)
    
    if not procedure_examples:
        print("\nNo procedure examples found. Exiting.")
        return
    
    # Show what we found
    print("Procedure Examples found:")
    for example in procedure_examples[:5]:
        print(f"  [{example['id']}] {example['name']} - cites references {example['cited_references']}")
    if len(procedure_examples) > 5:
        print(f"  ... and {len(procedure_examples) - 5} more")
    
    print("\n" + "="*80)
    print("STEP 2: Extracting IOCs from Referenced Reports")
    print("="*80)
    
    # Extract IOCs from each reference and store by reference number
    reference_iocs = {}
    
    total_refs = len(ref_mapping)
    for i, (ref_num, ref_info) in enumerate(sorted(ref_mapping.items()), 1):
        print(f"\n[{i}/{total_refs}] Reference #{ref_num}:")
        print(f"  URL: {ref_info['url'][:70]}...")
        
        iocs = extract_iocs_from_url(ref_info['url'])
        
        if iocs:
            reference_iocs[ref_num] = iocs
            total = sum(len(v) for v in iocs.values())
            print(f"  ✓ Found {total} IOCs (IPs:{len(iocs['ips'])} MD5:{len(iocs['md5'])} SHA1:{len(iocs['sha1'])} SHA256:{len(iocs['sha256'])} Emails:{len(iocs['emails'])})")
        else:
            print(f"  ✗ No IOCs found")
        
        time.sleep(2)  # Be polite
    
    print("\n" + "="*80)
    print("STEP 3: Organizing IOCs by Procedure Example")
    print("="*80)
    
    # Now associate IOCs with each procedure example
    organized_results = []
    
    for example in procedure_examples:
        example_iocs = {
            'ips': [],
            'md5': [],
            'sha1': [],
            'sha256': [],
            'emails': []
        }
        
        # Aggregate IOCs from all references cited by this example
        for ref_num in example['cited_references']:
            if ref_num in reference_iocs:
                ref_ioc = reference_iocs[ref_num]
                example_iocs['ips'].extend(ref_ioc['ips'])
                example_iocs['md5'].extend(ref_ioc['md5'])
                example_iocs['sha1'].extend(ref_ioc['sha1'])
                example_iocs['sha256'].extend(ref_ioc['sha256'])
                example_iocs['emails'].extend(ref_ioc['emails'])
        
        # Remove duplicates
        example_iocs['ips'] = list(set(example_iocs['ips']))
        example_iocs['md5'] = list(set(example_iocs['md5']))
        example_iocs['sha1'] = list(set(example_iocs['sha1']))
        example_iocs['sha256'] = list(set(example_iocs['sha256']))
        example_iocs['emails'] = list(set(example_iocs['emails']))
        
        total_iocs = sum(len(v) for v in example_iocs.values())
        
        organized_results.append({
            'id': example['id'],
            'name': example['name'],
            'description': example['description'],
            'cited_references': example['cited_references'],
            'iocs': example_iocs,
            'ioc_count': total_iocs
        })
        
        if total_iocs > 0:
            print(f"\n[{example['id']}] {example['name']}: {total_iocs} IOCs")
    
    # Summary
    print("\n" + "="*80)
    print("SUMMARY")
    print("="*80)
    
    total_procedure_examples = len(organized_results)
    examples_with_iocs = len([r for r in organized_results if r['ioc_count'] > 0])
    
    grand_total_ips = sum(len(r['iocs']['ips']) for r in organized_results)
    grand_total_md5s = sum(len(r['iocs']['md5']) for r in organized_results)
    grand_total_sha1s = sum(len(r['iocs']['sha1']) for r in organized_results)
    grand_total_sha256s = sum(len(r['iocs']['sha256']) for r in organized_results)
    grand_total_emails = sum(len(r['iocs']['emails']) for r in organized_results)
    grand_total = sum(r['ioc_count'] for r in organized_results)
    
    print(f"Procedure Examples: {total_procedure_examples}")
    print(f"Examples with IOCs: {examples_with_iocs}")
    print(f"\nTotal IOCs by type:")
    print(f"  • IP Addresses:  {grand_total_ips}")
    print(f"  • MD5 Hashes:    {grand_total_md5s}")
    print(f"  • SHA1 Hashes:   {grand_total_sha1s}")
    print(f"  • SHA256 Hashes: {grand_total_sha256s}")
    print(f"  • Email Addresses: {grand_total_emails}")
    print(f"  • TOTAL:         {grand_total}")
    
    # Save results
    output = {
        'technique_url': technique_url,
        'procedure_examples': organized_results,
        'summary': {
            'total_examples': total_procedure_examples,
            'examples_with_iocs': examples_with_iocs,
            'total_ips': grand_total_ips,
            'total_md5': grand_total_md5s,
            'total_sha1': grand_total_sha1s,
            'total_sha256': grand_total_sha256s,
            'total_emails': grand_total_emails,
            'total_iocs': grand_total
        }
    }
    
    save_results_to_json(output)
    
    # Show top examples by IOC count
    print("\n" + "="*80)
    print("All Procedure Examples by IOC Count:")
    print("="*80)

    sorted_results = sorted(organized_results, key=lambda x: x['ioc_count'], reverse=True)
    for i, result in enumerate(sorted_results, 1):
        print(f"\n{i}. [{result['id']}] {result['name']}")
        print(f"   Total IOCs: {result['ioc_count']}")
        iocs = result['iocs']
        print(f"   IPs: {len(iocs['ips'])} | MD5: {len(iocs['md5'])} | SHA1: {len(iocs['sha1'])} | SHA256: {len(iocs['sha256'])} | Emails: {len(iocs['emails'])}")

if __name__ == "__main__":
    main()