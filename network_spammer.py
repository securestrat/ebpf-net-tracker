import os
import sys
import time
import socket

print(f"SPAMMER_PID: {os.getpid()}", flush=True)

while True:
    # TCP Connection
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(2)
        s.connect(("example.com", 80))
        s.close()
    except Exception as e:
        pass
        
    # UDP DNS Query
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(2)
        # Standard dummy DNS query for google.com
        query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x06google\x03com\x00\x00\x01\x00\x01"
        s.sendto(query, ("8.8.8.8", 53))
        # Receive response
        data, addr = s.recvfrom(512)
        s.close()
    except Exception as e:
        pass
        
    time.sleep(2)
