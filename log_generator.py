
import json
import random
import time
import os
from datetime import datetime, timezone

LOG_DIR = "logs"
LOG_FILE = os.path.join(LOG_DIR, "auth.log")

os.makedirs(LOG_DIR, exist_ok=True)

users = ["admin",  "john", "alice", "root",  "guest"]

ips = [
      "192.168.1.10",
       "192.168.1.15",
       "205.0.113.25",
       "198.51.100.12",
       "10.0.0.8",
 ]

print("SIEM Log Generator Started")
print("Press CTRL+C to stop")

try:
     while True:
         event = {
             "timestamp": datetime.now(timezone.utc).isoformat(),
             "username": random.choice(users),
             "source_ip": random.choice(ips),
             "event_type": "login",
             "status": random.choices(["success",  "failed"], weights=[70,30],k=1)[0]
         }
         with open(LOG_FILE, "a", encoding="utf-8") as file:
             file.write(json.dumps(event) + "\n")

         print(event)
         time.sleep(2)

except KeyboardInterrupt: 
    print("\nLog generation stopped.")




