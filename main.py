import scapy.all as scapy
from scapy.all import get_if_list

print("Available Network Interfaces:")
print("--------------------------------")

interfaces = get_if_list()

for interface in interfaces:
    print(interface)