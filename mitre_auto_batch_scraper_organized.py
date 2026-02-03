import requests
from bs4 import BeautifulSoup
import iocextract
import time
import json
import re
from datetime import datetime

print("DEBUG: Script started!")  # <-- ADD THIS LINE

def load_technique_list(filename='all_mitre_techniques.json'):
    """Load the pre-generated technique list"""
    try:
        with open(filename, 'r') as f:
            return json.load(f)
    except FileNotFoundError:
        print(f"Error: {filename} not found!")
        print("Please run 'generate_technique_list.py' first.")
        return None

def extract_procedure_examples_with_references(technique_url):
    """
    Scrapes MITRE page and extracts Procedure Examples with their cited references
    """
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
            return [], {}
        
        # Get the table
        table = procedure_section.find_next('table')
        if not table:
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
            
            # Extract reference numbers cited in this row
            cited_refs = set()
            
            # Find superscript reference links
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
            
            # Find bracketed numbers in text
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
        
        # Map reference numbers to URLs
        ref_mapping = {}
        
        references_section = None
        for heading in soup.find_all(['h2', 'h3']):
            if heading.get_text().strip() == 'References':
                references_section = heading
                break
        
        if not references_section:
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
        
        return procedure_examples, ref_mapping
        
    except Exception as e:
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

def process_technique(technique):
    """Process a single technique and organize IOCs by procedure example"""
    technique_id = technique['id']
    technique_name = technique['name']
    technique_url = technique['url']
    
    # Extract procedure examples with their references
    procedure_examples, ref_mapping = extract_procedure_examples_with_references(technique_url)
    
    if not procedure_examples:
        return None
    
    # Extract IOCs from each reference
    reference_iocs = {}
    
    for ref_num, ref_info in ref_mapping.items():
        iocs = extract_iocs_from_url(ref_info['url'])
        if iocs:
            reference_iocs[ref_num] = iocs
        time.sleep(1)
    
    # Associate IOCs with each procedure example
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
    
    if organized_results:
        return {
            'technique_id': technique_id,
            'technique_name': technique_name,
            'technique_url': technique_url,
            'matrix': technique['matrix'],
            'procedure_examples': organized_results
        }
    
    return None

def main():
    print("="*80)
    print("MITRE ATT&CK Automated Batch IOC Extractor (Organized by ID)")
    print("="*80)
    print()
    
    # Load technique list
    print("Loading technique list...")
    techniques = load_technique_list()
    
    if not techniques:
        return
    
    print(f"✓ Loaded {len(techniques)} techniques\n")
    
    # Ask user which matrices to process
    print("Which matrices do you want to scrape?")
    print("  1. Enterprise only")
    print("  2. Mobile only")
    print("  3. ICS only")
    print("  4. Enterprise + Mobile")
    print("  5. All (Enterprise + Mobile + ICS)")
    
    choice = input("\nEnter choice (1-5): ").strip()
    
    # Filter techniques based on choice
    matrix_filter = {
        '1': ['Enterprise'],
        '2': ['Mobile'],
        '3': ['ICS'],
        '4': ['Enterprise', 'Mobile'],
        '5': ['Enterprise', 'Mobile', 'ICS']
    }
    
    selected_matrices = matrix_filter.get(choice, ['Enterprise'])
    filtered_techniques = [t for t in techniques if t['matrix'] in selected_matrices]
    
    print(f"\n✓ Will process {len(filtered_techniques)} techniques from {', '.join(selected_matrices)}")
    
    # Ask for confirmation
    print(f"\nThis will scrape {len(filtered_techniques)} techniques.")
    print(f"Estimated time: {len(filtered_techniques) * 2 // 60} - {len(filtered_techniques) * 5 // 60} minutes")
    
    confirm = input("\nProceed? (y/n): ").strip().lower()
    if confirm != 'y':
        print("Cancelled.")
        return
    
    print("\n" + "="*80)
    print("Starting scraping...")
    print("="*80)
    
    # Process each technique
    all_results = []
    processed_count = 0
    skipped_count = 0
    
    start_time = time.time()
    
    for i, technique in enumerate(filtered_techniques, 1):
        print(f"\n[{i}/{len(filtered_techniques)}] {technique['id']} - {technique['name'][:50]}...")
        
        result = process_technique(technique)
        
        if result:
            all_results.append(result)
            example_count = len(result['procedure_examples'])
            total_iocs = sum(ex['ioc_count'] for ex in result['procedure_examples'])
            processed_count += 1
            print(f"  ✓ {example_count} examples, {total_iocs} total IOCs")
        else:
            skipped_count += 1
            print(f"  ✗ No Procedure Examples")
        
        # Progress update every 10 techniques
        if i % 10 == 0:
            elapsed = time.time() - start_time
            avg_time = elapsed / i
            remaining = (len(filtered_techniques) - i) * avg_time
            print(f"\n  Progress: {i}/{len(filtered_techniques)} | Elapsed: {elapsed//60:.0f}m | Est. remaining: {remaining//60:.0f}m")
        
        time.sleep(2)
    
    # Final Summary
    print("\n" + "="*80)
    print("FINAL SUMMARY")
    print("="*80)
    print(f"Techniques processed: {len(filtered_techniques)}")
    print(f"Techniques with Procedure Examples: {processed_count}")
    print(f"Techniques skipped: {skipped_count}")
    
    if all_results:
        # Calculate totals
        total_examples = sum(len(t['procedure_examples']) for t in all_results)
        examples_with_iocs = sum(len([ex for ex in t['procedure_examples'] if ex['ioc_count'] > 0]) for t in all_results)
        
        grand_total_ips = 0
        grand_total_md5s = 0
        grand_total_sha1s = 0
        grand_total_sha256s = 0
        grand_total_emails = 0
        
        for technique in all_results:
            for example in technique['procedure_examples']:
                grand_total_ips += len(example['iocs']['ips'])
                grand_total_md5s += len(example['iocs']['md5'])
                grand_total_sha1s += len(example['iocs']['sha1'])
                grand_total_sha256s += len(example['iocs']['sha256'])
                grand_total_emails += len(example['iocs']['emails'])
        
        grand_total = grand_total_ips + grand_total_md5s + grand_total_sha1s + grand_total_sha256s + grand_total_emails
        
        print(f"\nProcedure Examples:")
        print(f"  Total: {total_examples}")
        print(f"  With IOCs: {examples_with_iocs}")
        
        print(f"\nGrand Total IOCs:")
        print(f"  • IP Addresses:  {grand_total_ips}")
        print(f"  • MD5 Hashes:    {grand_total_md5s}")
        print(f"  • SHA1 Hashes:   {grand_total_sha1s}")
        print(f"  • SHA256 Hashes: {grand_total_sha256s}")
        print(f"  • Email Addresses: {grand_total_emails}")
        print(f"  • TOTAL:         {grand_total}")
        
        # Save to file with timestamp
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        filename = f'mitre_iocs_organized_{timestamp}.json'
        
        output = {
            'metadata': {
                'timestamp': timestamp,
                'matrices': selected_matrices,
                'techniques_processed': len(filtered_techniques),
                'techniques_with_examples': processed_count
            },
            'summary': {
                'total_procedure_examples': total_examples,
                'examples_with_iocs': examples_with_iocs,
                'total_ips': grand_total_ips,
                'total_md5': grand_total_md5s,
                'total_sha1': grand_total_sha1s,
                'total_sha256': grand_total_sha256s,
                'total_emails': grand_total_emails,
                'total_iocs': grand_total
            },
            'techniques': all_results
        }
        
        with open(filename, 'w') as f:
            json.dump(output, f, indent=2)
        
        print(f"\n✓ Results saved to {filename}")
    
    elapsed_total = time.time() - start_time
    print(f"\n{'='*80}")
    print(f"✓ Complete! Total time: {elapsed_total//60:.0f} minutes {elapsed_total%60:.0f} seconds")
    print(f"{'='*80}")

if __name__ == "__main__":
    main()