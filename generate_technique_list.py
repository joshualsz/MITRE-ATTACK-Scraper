import json
import os

def extract_techniques(stix_data, matrix_name):
    """Extract techniques from STIX data"""
    techniques = []
    
    for obj in stix_data.get('objects', []):
        # Only process attack-pattern objects (these are techniques)
        if obj.get('type') == 'attack-pattern':
            # Skip deprecated/revoked techniques
            if obj.get('revoked') or obj.get('x_mitre_deprecated'):
                continue
            
            # Extract technique ID from external references
            external_refs = obj.get('external_references', [])
            technique_id = None
            
            for ref in external_refs:
                if ref.get('source_name') == 'mitre-attack':
                    technique_id = ref.get('external_id')
                    break
            
            if technique_id:
                techniques.append({
                    'id': technique_id,
                    'name': obj.get('name'),
                    'matrix': matrix_name,
                    'url': f"https://attack.mitre.org/techniques/{technique_id.replace('.', '/')}/"
                })
    
    return techniques

def main():
    print("="*80)
    print("MITRE ATT&CK Technique List Generator (Local Data Folder)")
    print("="*80)
    print()
    
    # Define paths to the STIX files in the data folder
    stix_files = {
        'Enterprise': 'data/enterprise-attack-18.1.json',
        'Mobile': 'data/mobile-attack-18.1.json',
        'ICS': 'data/ics-attack-18.1.json'
    }
    
    all_techniques = []
    
    # Process each matrix
    for matrix_name, filepath in stix_files.items():
        print(f"Processing {matrix_name} matrix...")
        
        if not os.path.exists(filepath):
            print(f"  ✗ File not found: {filepath}")
            print(f"    Make sure the file exists in the 'data' folder")
            continue
        
        try:
            with open(filepath, 'r', encoding='utf-8') as f:
                stix_data = json.load(f)
            
            techniques = extract_techniques(stix_data, matrix_name)
            all_techniques.extend(techniques)
            print(f"  ✓ Found {len(techniques)} techniques")
        except Exception as e:
            print(f"  ✗ Error: {e}")
            continue
    
    # Summary
    print("\n" + "="*80)
    print("SUMMARY")
    print("="*80)
    
    enterprise_count = len([t for t in all_techniques if t['matrix'] == 'Enterprise'])
    mobile_count = len([t for t in all_techniques if t['matrix'] == 'Mobile'])
    ics_count = len([t for t in all_techniques if t['matrix'] == 'ICS'])
    
    print(f"Enterprise techniques: {enterprise_count}")
    print(f"Mobile techniques: {mobile_count}")
    print(f"ICS techniques: {ics_count}")
    print(f"Total techniques: {len(all_techniques)}")
    
    # Save to file
    output_file = 'all_mitre_techniques.json'
    with open(output_file, 'w') as f:
        json.dump(all_techniques, f, indent=2)
    
    print(f"\n✓ Saved to {output_file}")
    
    # Show sample
    print("\n" + "="*80)
    print("Sample techniques:")
    print("="*80)
    for technique in all_techniques[:10]:
        print(f"  [{technique['id']}] {technique['name']} ({technique['matrix']})")
    
    if len(all_techniques) > 10:
        print(f"  ... and {len(all_techniques) - 10} more")
    
    print("\n" + "="*80)
    print("✓ Complete! You can now use this file with the batch scraper.")
    print("="*80)

if __name__ == "__main__":
    main()