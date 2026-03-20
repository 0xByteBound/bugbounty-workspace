import json
import sys

def fix_har(filepath):
    with open(filepath, 'r', errors='replace') as f:
        content = f.read()

    try:
        json.loads(content)
        print("File is valid JSON.")
        return
    except json.JSONDecodeError as e:
        print(f"JSON Error: {e}")
        error_idx = e.pos
        print(f"Error context (approx): {content[error_idx-50:error_idx+50]!r}")
        
        # Attempt to fix by truncating at the last valid entry or closing the structure
        # This is a heuristic. If the error is inside a string, we might need to close the string first.
        
        # Heuristic 2: Look for entry separator "},{"
        # This is safer than just "}," which might be inside a string.
        # We want to find the last occurrence before the error.
        
        last_separator = content.rfind('"},{"', 0, error_idx)
        if last_separator != -1:
            # content[last_separator] is '"', then '}', ',', '{', '"'
            # We want to cut after the '}' which is at index last_separator + 1
            cut_idx = last_separator + 2  # index of ','
            print(f"Found separator at {last_separator}. Truncating at {cut_idx} (excluding comma)")
            print(f"Tail before append: {content[cut_idx-20:cut_idx]!r}")
            
            # content[:cut_idx] ends with '}'
            fixed_content = content[:cut_idx] + "]}}"
            print(f"Tail after append: {fixed_content[-20:]!r}")
            
            try:
                json.loads(fixed_content)
                print("Fixed content is valid JSON.")
                with open(filepath, 'w') as f:
                    f.write(fixed_content)
                print("File saved.")
                return
            except json.JSONDecodeError as e4:
                print(f"Fix attempt 3 failed: {e4}")

if __name__ == "__main__":
    fix_har("recon/burp/hubspot-burp.har")
