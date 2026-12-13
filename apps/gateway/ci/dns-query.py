"""Envoie une requête DNS A et affiche le code de réponse et les adresses.

Usage : python3 dns-query.py HÔTE PORT NOM
"""

import socket
import struct
import sys

host, port, name = sys.argv[1], int(sys.argv[2]), sys.argv[3]
question = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
query = struct.pack(">HHHHHH", 0x4144, 0x0100, 1, 0, 0, 0) + question + struct.pack(">HH", 1, 1)
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.settimeout(5)
sock.sendto(query, (host, port))
reply = sock.recv(4096)
rcode = reply[3] & 0x0F
answers = struct.unpack(">H", reply[6:8])[0]
addresses = []
offset = 12 + len(question) + 4
for _ in range(answers):
    # Nom compressé (pointeur) ou en clair.
    if reply[offset] & 0xC0 == 0xC0:
        offset += 2
    else:
        while reply[offset]:
            offset += reply[offset] + 1
        offset += 1
    rtype, _, _, length = struct.unpack(">HHIH", reply[offset : offset + 10])
    offset += 10
    if rtype == 1:
        addresses.append(socket.inet_ntoa(reply[offset : offset + length]))
    offset += length
print(rcode, " ".join(addresses))
