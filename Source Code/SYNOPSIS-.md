CRYPTOGRAPHY AND NETWORK SECURITY  |  CSEG3040
End to End Encrypted Messaging System
Project Synopsis
PBL 1  •  Academic Session 2026–27  •  B.Tech CSE (Cyber Security), Semester 5
Item	Details
Project title	End to End Encrypted Messaging System
Team / group	Group 2 – Team Axiom
Team leader	Ujjwal Gupta (SAP ID 590011935)
Course	Cryptography and Network Security (CSEG3040)

1  Project identity and team
This is a five-member PBL 1 project. The team will build and demonstrate a small one-to-one messaging prototype. Each member has one clear module so that the implementation, testing and viva explanation can be divided fairly. The team leader will coordinate integration and the final submission.
No.	Team member	SAP ID	Assigned module
1	Ujjwal Gupta	590011935	M1 Session setup
2	Dibyansu Rana	590013509	M2 Message encryption
3	Akshat Shrivastava	590016184	M3 Packet and message flow
4	Gautam Shyamnani	590013078	M4 Replay protection
5	Sarthak Panwar	590017905	M5 Relay and demo

2  Introduction and problem statement
A normal relay-based chat application may be able to read messages while it forwards them. Encrypting only the connection to the server does not prevent this. In an end-to-end encrypted design, the sender encrypts the text and only the intended receiver decrypts it. The relay sees and forwards an encrypted packet, not the readable message.
Encryption alone does not meet the full project objective. The clients must establish a session with the right peer, detect a changed packet, and reject a valid packet that an attacker sends again. This project focuses on those three checks in a small educational setting. It is intended for a controlled demonstration on one computer or a private lab network, not for public deployment.
3  Objective and expected result
Project objective: Exchange authenticated encrypted messages with secure session establishment, replay protection and message-integrity verification.
The expected result is a working demonstration in which two clients can start an authenticated session, send text through a relay, and display it only after decryption and verification. A wrong secret or altered session proof must stop the session. A changed message must fail integrity verification. A repeated or older message must be rejected. These are proposed outcomes; actual observations will be recorded during testing.
4  Proposed solution and use case
The prototype uses two command-line clients, Alice and Bob, plus a small TCP relay. Before running the application, Alice and Bob receive the same randomly generated 32-byte secret through a trusted offline exchange. This can be a direct file copy in the lab. The secret is never uploaded to the relay or sent in a network packet. It is not a human-memorable password.
When the clients connect, each generates a fresh random session value. They exchange these values and prove that they know the shared secret with HMAC-SHA256. The proof includes both values and the client roles, so an old proof cannot be reused for a fresh session. The same secret and fresh values are then used with separately labelled HMAC operations to derive one AES-256 key for Alice-to-Bob messages and another for Bob-to-Alice messages. The shared secret stays at the endpoints.
Each sender numbers its messages 1, 2, 3 and so on. AES-GCM encrypts the text and authenticates the packet header, including the message number. The number also provides a unique 12-byte nonce under that direction’s session key. The receiver verifies the authentication tag before accepting the number or showing text. It keeps the highest accepted number for each direction and rejects a repeated or lower number.
4.1  Example user flow
1.	Alice and Bob load their locally stored shared secret and start their client programs.
2.	The clients connect through the relay, exchange fresh session values, and verify their HMAC proofs.
3.	Alice types a short message. Her client encrypts it, adds the authenticated message number, and sends a JSON packet.
4.	The relay forwards the packet to Bob without a decryption key. Bob verifies it and displays the recovered text.
5.	The team repeats the test after changing a packet or resending an old packet; Bob rejects it.
5  Scope of the prototype
5.1  Included
•	One-to-one text chat between two named clients on localhost or a private lab network.
•	Manual offline distribution of one randomly generated shared secret to the two clients.
•	Fresh session values, HMAC-SHA256 proof of shared-secret possession, and separate keys for the two sending directions.
•	AES-256-GCM protection for messages, with the routing/session header and message number authenticated as additional data.
•	A simple increasing counter for replay protection; a packet is accepted only after its encryption tag verifies.
•	A basic TCP relay, command-line client, and a small set of normal and negative tests.
5.2  Excluded
Group chats, public accounts, a mobile or web interface, a database, offline message queues, password recovery, certificates, public-key exchange, key rotation during a session, concurrent sessions, and production deployment are outside this PBL 1 prototype. Out-of-order message delivery is also outside scope: the receiver accepts only a number higher than the last accepted number. The system does not provide forward secrecy or conceal communication metadata.
6  System architecture
Component	What it does	What it knows
Client A	Creates session proof; encrypts outgoing text; verifies incoming packets and replay counter.	Shared secret, session keys, plaintext.
TCP relay	Receives a line-delimited packet and forwards it to the named recipient.	Routing IDs, packet size and timing; encrypted bytes.
Client B	Performs the same checks and cryptographic operations as Client A.	Shared secret, session keys, plaintext.

Trusted boundary: only the two clients hold the shared secret and session keys. The relay is treated as untrusted and is not asked to perform encryption or decryption. The relay may drop, delay or copy packets, but such actions cannot make it read plaintext or create a valid message without the secret, assuming the client devices and cryptographic library remain safe.
7  Simple security design
Item	Design choice and purpose
Shared secret	32 random bytes generated once with Python’s secrets module; copied offline to both clients.
Session values	A new random value from each client for each connection; old proofs do not match a fresh session.
Session proof	HMAC-SHA256 over fixed role labels, identities and both session values; both sides verify before chatting.
Session keys	Two 32-byte keys derived with HMAC-SHA256 using distinct A-to-B and B-to-A labels.
Encryption	AES-256-GCM from the cryptography library protects the text and checks the header.
Replay check	A message counter per sending direction; duplicate and lower counters are rejected after authentication.

7.1  Packet format and processing rules
For ease of debugging, the prototype will use one JSON object per line over TCP. A message packet contains a type, sender ID, receiver ID, session ID, message number, and Base64-encoded encrypted bytes. The session ID is derived from the two fresh session values, so packets from another session are rejected. The clients validate field types, lengths, direction and session ID. The relay uses only routing fields. A maximum packet size will be enforced to keep malformed input from consuming unlimited memory.
The sender builds a fixed byte representation of the header and passes it to AES-GCM as authenticated associated data. The 12-byte nonce is formed from a fixed four-byte prefix and an eight-byte big-endian counter. Separate keys for each direction and a fresh key for each session prevent reuse of a nonce with the same key while counters are unique. The counter starts at 1 and is never allowed to wrap. The receiver changes its stored replay counter only after successful AES-GCM verification.
For the session proof and the two traffic keys, each HMAC input has a different fixed label. The proof also includes the client identities, roles and both fresh values. This separation prevents the same HMAC output from being reused for a different purpose. The clients compare proofs with a constant-time comparison function. The raw shared secret and derived keys are never printed in a normal trace.
7.2  Short replay example
Arrival at Bob	Counter check after valid tag	Decision
Message 1	1 is higher than 0	Accept; store 1
Message 2	2 is higher than 1	Accept; store 2
Copy of message 2	2 is not higher than 2	Reject duplicate
Delayed message 1	1 is not higher than 2	Reject old packet

This deliberately simple rule rejects out-of-order packets too. That behaviour is acceptable for the planned ordered TCP demonstration and is stated as a limitation, not hidden as a security feature.
7.3  Security assumptions
•	The offline shared-secret transfer is trusted, and the relay never receives the secret.
•	Both client devices remain uncompromised; the operating system provides strong random bytes.
•	The AES-GCM and HMAC implementations in the chosen libraries are used correctly.
•	The relay may observe, modify, copy, reorder or drop traffic but cannot guess the random shared secret.
7.4  Terms the team will explain in the viva
Term	Plain meaning in this project
Shared secret	The random value placed on both client machines before the session; it is not sent through the relay.
Fresh session value	A new random value contributed by each client so a session is different from an earlier one.
HMAC proof	A keyed check that shows the peer knows the shared secret without revealing it.
Session key	A key used only for one chat session and one sending direction.
Nonce	A value used once with an AES-GCM key; here it is built from the message counter.
Authentication tag	The AES-GCM check value; a changed packet fails verification.

8  Five-module responsibility plan
Owner	Module	Main tasks and evidence
Ujjwal Gupta	M1 Session setup	Load and validate shared secret; exchange fresh values; create/verify HMAC proofs; derive directional keys. Evidence: matching-key trace, wrong-secret and modified-proof results.
Dibyansu Rana	M2 Encryption	Use AES-GCM for seal/open; construct nonce from counter; handle authentication failure. Evidence: text round-trip, wrong-key and changed-ciphertext results.
Akshat Shrivastava	M3 Packet flow	Define JSON fields and size limits; encode/decode packets; join session, encryption and receipt paths. Evidence: format examples and malformed-packet results.
Gautam Shyamnani	M4 Replay check	Maintain accepted counters; reject duplicate/lower numbers; update only after valid tag. Evidence: counter trace and replay tests.
Sarthak Panwar	M5 Relay and demo	Build the small TCP forwarding server and terminal client; prepare repeatable demonstration and relay logs. Evidence: two-client demo and encrypted relay capture.

Module interfaces will be agreed before coding: session setup returns the two directional keys and session ID; encryption accepts key, header, counter and plaintext; packet handling returns validated fields; replay handling reports accept or reject. This keeps the modules small and lets each member test independently.
9  Tools and technologies
Tool	Purpose and reason
Python 3	One familiar language for clients, relay and test scripts.
cryptography library	Ready-made AESGCM implementation; no hand-written encryption algorithm.
Standard library: socket, json, base64	Basic networking and readable packet format.
Standard library: secrets, hmac, hashlib	Secure random values and HMAC-SHA256 session checks.
unittest or simple test scripts	Repeatable pass/fail checks without extra test infrastructure.
Git	Version history and integration of the five modules.

The prototype does not require asyncio, Rich, an attack proxy, a database, a web framework or a separate cryptographic testing library. Test scripts can resend or change captured packets directly.
10  Preliminary test plan
The following tests describe intended verification. The team will record actual inputs, pass/fail results and any correction in the final report; no result is claimed at synopsis stage.
Test case	Expected observation	Evidence
Correct setup	Both clients verify the proofs and obtain compatible directional keys.	Session trace with secrets hidden.
Wrong secret	Proof verification fails; no chat session starts.	Failure log.
Old or changed proof	Handshake stops.	Pass/fail case record.
Normal text	Receiver displays the exact original text, including Unicode.	Sender/receiver transcript.
Changed ciphertext, tag or header	AES-GCM verification fails; no plaintext is displayed.	Edited packet and rejection log.
Duplicate packet	Second delivery is rejected.	Counter trace.
Lower message number	Old packet is rejected.	Counter trace.
Changed message number	Header authentication fails; a forged higher number cannot move replay state.	Edited packet and counter trace.
Packet from earlier session	Session ID or authentication check fails.	Old packet and rejection log.
Malformed or oversized JSON	Packet is rejected without crashing the client.	Input/error log.
Relay visibility	Relay receives ciphertext and routing fields, not message text or keys.	Relay log inspection.

The team may also record setup time and message delivery time for a small fixed number of runs, plus packet size. These measurements will be reported as observed values rather than promised performance guarantees.
10.1  Test procedure and records
Each negative case will start from a successful baseline exchange. The team will save the original packet, alter only the named field or resend it, and record whether the receiver produced plaintext, changed its replay counter or remained connected. At least one ordinary English message, one Unicode message and one empty message will be tested. The test log will identify the software version and run count. No test will treat absence of plaintext in a relay log alone as proof that every possible leak is absent; the team will also inspect which process receives the secret.
10.2  Completion criteria
A working submission will start a session only when both clients prove possession of the same secret; deliver ordinary and Unicode text exactly; reject modified, repeated and earlier-session packets without showing plaintext; and keep the relay free of decryption keys. For every failed case the client should report a simple error and continue or end cleanly. The team will record observed results and explain any unmet criterion rather than claiming security from an untested design.
11  Course outcome alignment
The course plan supplied for this revision spans Units I–V. The live messaging path uses selected topics from Units I, II, IV and V. Unit III appears in a separate explanatory exercise so that the team can connect public-key theory to the project without adding an unauthenticated or toy public-key method to the chat.
Unit / CO	Concepts used in the project	Evidence or activity
I / CO1	Confidentiality, integrity, authentication; passive reading versus active tampering or replay; limitations of classical ciphers.	Threat table and normal/attack demonstrations.
II / CO2	Block cipher AES, mode selection, key distribution and secure random values.	AES-GCM chat; offline key setup; ECB/CBC/GCM comparison exercise.
III / CO3	Modular arithmetic, RSA and Diffie–Hellman as public-key alternatives.	Small classroom calculation and design comparison only.
IV / CO4	SHA-256 and HMAC; why a plain hash does not authenticate a sender.	Session-proof check and wrong-secret test.
V / CO5	Secure communication, access control, attacks and countermeasures; TLS versus end-to-end protection.	Relay boundary diagram and attack results.

11.1  Unit I: security goals and attacker behaviour
The message text needs confidentiality against a passive observer, while the packet needs integrity and sender authentication against an active attacker. Replaying an old packet is also an active attack even when its ciphertext has not changed. The team will use an attack table to show which service handles each case. Classical substitution and transposition ciphers may be shown on a short sample sentence to explain why they are unsuitable for private chat. Steganography hides the existence of a message but does not by itself provide the verification required here; it is a comparison topic, not a component of the system.
11.2  Unit II: AES and mode selection
AES is the implemented block cipher. GCM is selected because it provides authenticated encryption: the receiver checks both the encrypted text and the visible header before accepting the message. A separate classroom demonstration can encrypt repeated blocks with ECB to show pattern leakage, and can compare CBC encryption with GCM authentication. ECB and unauthenticated CBC will never protect live chat messages. DES, Triple DES and Simple DES are useful for explaining course history and Feistel ideas but are not chosen for the message path. The 32-byte secret and fresh session values illustrate secure random generation and a practical, manual form of key distribution for a two-person prototype.
11.3  Unit III: public-key alternatives
The course introduces modular arithmetic, RSA and Diffie–Hellman. The report will include one small worked modular-arithmetic example and a small-number Diffie–Hellman demonstration to show how two parties can calculate a common value. The numbers in that exercise are intentionally insecure and are never used by the messaging program. The team will explain that bare Diffie–Hellman does not identify the peer and can be intercepted by a man-in-the-middle attacker. A future authenticated public-key design could remove the manual shared-secret step, but implementing and verifying that design is outside this project.
11.4  Unit IV: hash functions and HMAC
SHA-256 is studied as a message-digest function. A plain SHA-256 digest can detect an accidental change if a trusted copy is available, but anyone who changes a message could also recompute the digest. HMAC-SHA256 adds the offline secret so the clients can check the session proof. The project uses the library implementation and will show a wrong-secret proof failure. MD5 and SHA-1 are discussed as historical course algorithms; they are not selected for session authentication.
11.5  Unit V: communication layers
A TLS connection can protect one network link, such as client to relay, but a relay that decrypts at that link could still read the message. In this project, encryption happens at the sending client and decryption at the receiving client. The relay routes ciphertext only. The team will explain the remaining access condition (knowledge of the shared secret), the countermeasures for tampering and replay, and limitations such as metadata visibility and denial of service. VPN, wireless, mobile and cloud security are comparison topics rather than extra implementation requirements.
12  Course-linked demonstrations
These short exercises support the course presentation and final report. They are separate from the live chat protocol. In particular, no classical cipher, Simple DES example or small-number Diffie–Hellman result will protect a real chat packet.
Course topic	Planned exercise	What the team should explain
Classical ciphers	Encrypt one short phrase using Caesar or Vigenère, then compare it with the original.	Frequency and repeated-pattern limitations; historical role.
Transposition	Rearrange a short phrase with a column order.	Reordering alone does not provide modern confidentiality or integrity.
DES and Feistel ideas	Draw one simplified round or refer to a classroom Simple DES example.	Round structure and why the live system chooses AES instead.
AES modes	Apply ECB and GCM to repeated test data in an isolated script.	Visible pattern leakage in ECB; GCM tag rejection after alteration.
RSA and Diffie–Hellman	Work one small modular-arithmetic example on paper.	Public-key principles, and why unauthenticated DH is not a safe drop-in replacement.
SHA-256 and HMAC	Change a message and recompute a plain hash; then try a wrong HMAC key.	A public digest differs from a secret-key authentication check.
TLS and E2EE	Draw client–relay and client–client protection boundaries.	Link encryption and endpoint encryption protect different trust boundaries.

The team will save a screenshot or short output for each exercise and identify it as a teaching demonstration. It will not be counted as evidence that the live messaging system is secure. The live system is judged by its own session, message-integrity and replay tests.
13  Threats and countermeasures
Attacker action	Protection in this design	Remaining limit
Read relay traffic	AES-GCM encrypts the text at the sender.	Routing identities, size and timing remain visible.
Modify ciphertext or header	AES-GCM tag verification fails.	A hostile relay can still discard the packet.
Pretend to be a client during setup	HMAC proof requires the offline shared secret.	A leaked secret defeats this check.
Replay a valid message	Authenticated counter must be higher than the last accepted value.	Delayed older messages are rejected.
Replay an old session packet	Fresh session values and session ID bind the packet to a new session.	Freshness depends on secure random generation.
Block all messages	No cryptographic method in this prototype can force delivery.	Availability is outside scope.

The attacker is assumed to control the relay or network path but not the client machines or their offline shared secret. The table makes clear that a security mechanism may reject a forged message without guaranteeing delivery.
14  Stage-wise work plan
Stage	Main activity	Planned output
1 Synopsis	Confirm the problem, objective, scope, simple design and module owners.	Approved synopsis and clear responsibilities.
2 Design	Agree packet fields, session messages, interfaces, tests and demonstration steps.	Small architecture diagram and test checklist.
3 Development	Each member implements and tests an assigned module.	Five working modules and version history.
4 Integration	Connect clients to relay and run complete chat flow.	Repeatable one-to-one chat demo.
5 Testing	Run normal, wrong-secret, tamper, replay and malformed-input cases; fix observed defects.	Results table with evidence and corrections.
6 Evaluation	Prepare report, presentation and individual explanations.	Final report, demo and viva preparation.

Dates for the later stages will follow faculty instructions.
15  Limitations and future improvements
A compromised client or leaked shared secret can expose messages. Since the same long-term shared secret helps derive session keys, the design does not provide forward secrecy if that secret is later stolen and past traffic was recorded. The relay can still see communication metadata and can prevent delivery. Manual key sharing is practical for a two-client lab demonstration but does not scale to many users. As future work, the team could study authenticated public-key exchange, key rotation, group chat, offline messages and better handling of out-of-order delivery.
16  Initial references
•	NIST SP 800-38D, Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC, https://csrc.nist.gov/pubs/sp/800/38/d/final.
•	H. Krawczyk, M. Bellare and R. Canetti, RFC 2104, HMAC: Keyed-Hashing for Message Authentication, https://www.rfc-editor.org/info/rfc2104/.
•	Python Cryptographic Authority, cryptography documentation, https://cryptography.io/en/stable/hazmat/primitives/aead/.
•	Python Software Foundation, secrets documentation, https://docs.python.org/3/library/secrets.html.
•	W. Stallings, Cryptography and Network Security: Principles and Practice, 7th ed., Pearson, 2017.
17  Conclusion
The proposed system gives the team a focused way to demonstrate the complete project objective. Two clients authenticate a new session using a shared secret and fresh values, encrypt messages at the endpoints, verify integrity with AES-GCM, and reject repeated messages with counters. A relay forwards only encrypted packets. The design keeps the core security ideas visible, divides work among five members, and supports clear tests with a manageable implementation.
18  AI use disclosure
AI assistance was used to simplify and organise this synopsis. The team remains responsible for reviewing the design, building the prototype, testing it and explaining it during evaluation.
