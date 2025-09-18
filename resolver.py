import dns.message
import dns.query
import dns.rdatatype
import dns.name
import sys
import time

# A list of root server IP addresses. We'll start our search with one of these.
# You can get an updated list from https://www.iana.org/domains/root/servers
ROOT_SERVERS = [
    '198.41.0.4',    # a.root-servers.net
    '199.9.14.201',  # b.root-servers.net
    '192.33.4.12',   # c.root-servers.net
    '199.7.91.13',   # d.root-servers.net
    '192.203.230.10',# e.root-servers.net
    '192.5.5.241',   # f.root-servers.net
    # ... more can be added
]

# Cache to store resolved hostnames to avoid re-resolving them
# This is a simple optimization.
cache = {}

def resolve(domain_name, server_ip, hop_sequence):
    """
    Recursively resolves a domain name by querying DNS servers.

    Args:
        domain_name (str): The domain name to resolve.
        server_ip (str): The IP address of the DNS server to query.
        hop_sequence (list): A list to track the servers queried.

    Returns:
        The final IP address (str) or None if not found.
    """
    query = dns.message.make_query(domain_name, dns.rdatatype.A)
    hop_sequence.append(f"Querying {server_ip} for {domain_name}")

    try:
        # Send the query to the server via UDP with a 2-second timeout
        response = dns.query.udp(query, server_ip, timeout=2)
    except dns.exception.Timeout:
        hop_sequence.append(f"Timeout querying {server_ip}")
        return None
    except Exception as e:
        hop_sequence.append(f"Error querying {server_ip}: {e}")
        return None

    # ---- 1. Check the ANSWER section ----
    if response.answer:
        for record_set in response.answer:
            for record in record_set:
                # Requirement: If ANSWER contains a CNAME, follow it.
                if record.rdtype == dns.rdatatype.CNAME:
                    cname = record.target.to_text()
                    hop_sequence.append(f"Found CNAME: {cname}. Restarting resolution.")
                    # Restart the whole process for the CNAME from a root server
                    return resolve_from_root(cname, hop_sequence)
                
                # Requirement: We found our A record!
                if record.rdtype == dns.rdatatype.A:
                    ip = record.to_text()
                    hop_sequence.append(f"Found A record: {ip}")
                    cache[domain_name] = ip # Cache the final result
                    return ip
    
    # ---- 2. If no ANSWER, check ADDITIONAL for next-hop IPs ----
    if response.additional:
        for record_set in response.additional:
            for record in record_set:
                # Find an IP for the next server in the additional section (glue record)
                if record.rdtype == dns.rdatatype.A:
                    next_server_ip = record.to_text()
                    return resolve(domain_name, next_server_ip, hop_sequence)

    # ---- 3. If no IPs in ADDITIONAL, resolve an NS hostname from AUTHORITY ----
    if response.authority:
        for record_set in response.authority:
            for record in record_set:
                if record.rdtype == dns.rdatatype.NS:
                    ns_hostname = record.target.to_text()
                    hop_sequence.append(f"Found NS: {ns_hostname}. Resolving it...")
                    
                    # Check cache first
                    if ns_hostname in cache:
                        ns_ip = cache[ns_hostname]
                    else:
                        # Recursively resolve the nameserver's hostname to get its IP
                        ns_ip = resolve_from_root(ns_hostname, hop_sequence)
                    
                    if ns_ip:
                        # Now that we have the NS IP, continue our original query
                        return resolve(domain_name, ns_ip, hop_sequence)

    # If we get here, the resolution failed at this step
    hop_sequence.append(f"Resolution failed after querying {server_ip}")
    return None

def resolve_from_root(domain_name, hop_sequence):
    """
    Helper function to start resolution from the root servers.
    It will iterate through the list of root servers until one responds.
    """
    for server_ip in ROOT_SERVERS:
        # Try resolving with the current root server
        result = resolve(domain_name, server_ip, hop_sequence)
        
        # If the result is not None (meaning we got an IP or started a successful chain)
        # and we didn't just get a timeout from this server, then we can proceed.
        if result or not hop_sequence[-1].startswith("Timeout"):
            return result
            
    # If all root servers fail, return None
    hop_sequence.append("All root servers timed out or failed.")
    return None

# ---- Main execution ----
if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python resolver.py <domain_name>")
        sys.exit(1)
        
    target_domain = sys.argv[1]
    
    print(f"Resolving: {target_domain}\n")
    start_time = time.time()
    
    hops = []
    final_ip = resolve_from_root(target_domain, hops)
    
    duration = time.time() - start_time
    
    print("--- Hop Sequence ---")
    for hop in hops:
        print(hop)
    print("--------------------\n")
    
    if final_ip:
        print(f"✅ Final IP Address for {target_domain}: {final_ip}")
    else:
        print(f"❌ Could not resolve {target_domain}")
        
    print(f"\nFinished in {duration:.2f} seconds.")
