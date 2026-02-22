#!/usr/bin/python

'''
Auto-tunes the number of cores for best hashes/sec.
On first run it benchmarks candidate core counts, saves the best to best_cores.txt,
then uses that value permanently. Delete best_cores.txt to re-run the tuning.
'''

import time
import datetime as dt
import smtplib
import os
import multiprocessing
import binascii, hashlib, base58, ecdsa

CONFIG_FILE = 'best_cores.txt'
TUNE_DURATION = 30	# seconds to benchmark each candidate core count


def ripemd160(x):
    d = hashlib.new('ripemd160')
    d.update(x)
    return d


r = 0


def seek(r, wallet, counter=None):
	LOG_EVERY_N = 10000
	COUNTER_BATCH = 500	# update shared counter every N hashes to reduce lock contention
	start_time = dt.datetime.today().timestamp()
	i = 0
	local_count = 0
	print("Core " + str(r) + ":  Searching Private Key..")
	while True:
		i += 1
		local_count += 1
		# generate private key , uncompressed WIF starts with "5"
		priv_key = os.urandom(32)
		fullkey = '80' + binascii.hexlify(priv_key).decode()
		sha256a = hashlib.sha256(binascii.unhexlify(fullkey)).hexdigest()
		sha256b = hashlib.sha256(binascii.unhexlify(sha256a)).hexdigest()
		WIF = base58.b58encode(binascii.unhexlify(fullkey + sha256b[:8]))

		# get public key , uncompressed address starts with "1"
		sk = ecdsa.SigningKey.from_string(priv_key, curve=ecdsa.SECP256k1)
		vk = sk.get_verifying_key()
		publ_key = '04' + binascii.hexlify(vk.to_string()).decode()
		hash160 = ripemd160(hashlib.sha256(binascii.unhexlify(publ_key)).digest()).digest()
		publ_addr_a = b"\x00" + hash160
		checksum = hashlib.sha256(hashlib.sha256(publ_addr_a).digest()).digest()[:4]
		publ_addr_b = base58.b58encode(publ_addr_a + checksum)
		priv = WIF.decode()
		pub = publ_addr_b.decode()
		time_diff = dt.datetime.today().timestamp() - start_time
		# flush local count into shared counter in batches
		if counter is not None and local_count >= COUNTER_BATCH:
			with counter.get_lock():
				counter.value += local_count
			local_count = 0
		if (i % LOG_EVERY_N) == 0:
			print('Core :' + str(r) + " K/s = " + str(round(i / time_diff, 2)))
		#print ('Worker '+str(r)+':'+ str(i) + '.-  # '+pub + ' # -------- # '+ priv+' # ')
		if str(pub) in wallet:
			msg = "\nPublic: " + str(pub) + " ---- Private: " + str(priv) + "YEI"
			text = msg
			#UNCOMMENT IF 2FA from gmail is activated, or risk missing your winning ticket;)
			#server = smtplib.SMTP("smtp.gmail.com", 587)
			#server.ehlo()
			#server.starttls()
			#server.login("example@gmail.com", "password")
			#fromaddr = "example@gmail.com"
			#toaddr = "example@gmail.com"
			#server.sendmail(fromaddr, toaddr, text)
			print(text)
			with open('Wallets.txt','a') as f:
				f.write(priv)
				f.write('     ')
				f.write(pub)
				f.write('\n')
				f.close()
			
			print ('WINNER WINNER CHICKEN DINNER!!! ---- ' +dt.datetime.now().strftime('%Y-%m-%d %H:%M:%S'), pub, priv)
			time.sleep(30)
			break
					

def tune_cores(wallets):
	cpu_count = multiprocessing.cpu_count()
	# build candidate list: 1, 2, 4, 8 ... up to 2x logical cores, plus exact cpu_count
	candidates = []
	c = 4
	while c <= cpu_count * 2:
		candidates.append(c)
		c += 2
	candidates.append(cpu_count)
	candidates.append(cpu_count + cpu_count // 2)
	candidates = sorted(set(candidates))

	print("\n[AutoTune] Detected " + str(cpu_count) + " logical CPU(s)")
	print("[AutoTune] Will test core counts: " + str(candidates))
	print("[AutoTune] Each test runs for " + str(TUNE_DURATION) + " seconds ...\n")

	best_cores = 1
	best_hps = 0
	results = {}

	for n in candidates:
		counter = multiprocessing.Value('l', 0)
		jobs = []
		print("[AutoTune] Testing " + str(n) + " core(s) ...")
		for r in range(n):
			p = multiprocessing.Process(target=seek, args=(r, wallets, counter))
			jobs.append(p)
			p.start()
		time.sleep(TUNE_DURATION)
		for p in jobs:
			p.terminate()
		for p in jobs:
			p.join()
		hps = counter.value / TUNE_DURATION
		results[n] = round(hps, 1)
		print("[AutoTune] " + str(n) + " core(s) -> " + str(round(hps, 1)) + " H/s total")
		if hps > best_hps:
			best_hps = hps
			best_cores = n

	print("\n[AutoTune] --- Results ---")
	for n, hps in sorted(results.items()):
		marker = " <-- BEST" if n == best_cores else ""
		print("  " + str(n) + " core(s): " + str(hps) + " H/s" + marker)
	print("[AutoTune] Saving best core count (" + str(best_cores) + ") to " + CONFIG_FILE)
	with open(CONFIG_FILE, 'w') as f:
		f.write(str(best_cores))
	print("[AutoTune] Done. To re-run tuning, delete " + CONFIG_FILE + "\n")
	return best_cores


if __name__ == '__main__':
	wallets = set(line.strip() for line in open('bit.txt'))

	if os.path.exists(CONFIG_FILE):
		with open(CONFIG_FILE, 'r') as f:
			cores = int(f.read().strip())
		print("[Config] Loaded saved optimal core count: " + str(cores) + " (delete " + CONFIG_FILE + " to re-tune)")
	else:
		print("[AutoTune] No saved config found. Running auto-tune to find best core count...")
		cores = tune_cores(wallets)

	print("[Main] Starting search with " + str(cores) + " core(s) ...\n")
	jobs = []
	for r in range(cores):
		p = multiprocessing.Process(target=seek, args=(r, wallets))
		jobs.append(p)
		p.start()

