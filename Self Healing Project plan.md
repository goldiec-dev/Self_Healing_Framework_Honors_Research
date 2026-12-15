\# Summary 

This project investigates how Internet of Things (IoT) devices can autonomously recover from malware 

infections or unauthorized state changes. Rather than relying on external network administrators to patch 

or reset a compromised device, the research explores how an infected system can recognize its own 

corrupted state and fix itself. This will be achieved by integrating self-healing mechanisms.

\## Self-Healing  

Self-healing describes a system’s ability to detect a failure or compromised state and automatically take 

steps to return itself to a trusted condition. For this project, the system will maintain a read-only, 

cryptographically signed baseline representing the IoT device’s known-good state. The system will 

continuously monitor the device for three types of security events: changes to the hashes of critical files, 

failed continuous authentication checks, and behavior that differs from the device’s expected activity.

If any of these conditions indicate that the device may have been compromised, the system will 

automatically isolate it from the main network to prevent further communication or lateral movement. 

The recovery process will then restore the device using the trusted baseline. Potentially compromised 

data will be cleared as part of the simulated recovery process, and the restored system will be checked 

against the known-good state. The device will then be required to successfully re-authenticate and 

demonstrate that it has returned to its expected state before it is allowed to rejoin the network.

\## Implementation 

For demonstration, I will run three docker containers connected together on my laptop.  

\### IoT App

Functions as MQTT client while monitoring file integrity, 

maintaining authentication status, and reporting activity to the 

watchdog. 

\### WatchDog

Maintains baseline and monitors IoT device

\### Controller

Quarantines IOT container and initiates recovery

