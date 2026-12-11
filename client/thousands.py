import socket
import time
import argparse

SERVER_HOST = '10.0.0.5' #server's ip addr
SERVER_PORT = 9000 #server's port
TIMEOUT_SECONDS = 5.0
connections = []
recv_match = 0

parser = argparse.ArgumentParser()

parser.add_argument("-n", "--num", type=int, default=100)
args = parser.parse_args()

COUNT = args.num

print(f"Running {args.num} connections")

try: 
    #go in a loop and connect on 1k ports, let socket library find the rihgt one to use
    t0 = time.perf_counter_ns()
    for i in range(COUNT):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(TIMEOUT_SECONDS)

        try: 
            s.connect((SERVER_HOST, SERVER_PORT))
            connections.append(s)
        except (TimeoutError, OSError) as e:
            print(f"Connection {i} failed: {e}")
            s.close()
    t1 = time.perf_counter_ns()
    for idx, conn in enumerate(connections):
        try:
            conn.sendall(f"Ping {idx}".encode())
        except TimeoutError:
            print(f"Socket {idx} timed out")
        except OSError as e:
            print(f"Socket {idx} error {e}")
    t2 = time.perf_counter_ns()

    recv_match = 0
    for idx, conn in enumerate(connections):
            try:
                data = conn.recv(1024)
                if data == f"Ping {idx}".encode():
                    recv_match += 1
            except TimeoutError:
                print(f"Socket {idx} timed out")
            except OSError as e:
                print(f"Socket {idx} error {e}")
    t3 = time.perf_counter_ns()

finally:
    for conn in connections:
        try:
            conn.shutdown(socket.SHUT_WR)
            while conn.recv(4096):
                pass
            conn.close()
        except TimeoutError:
            print(f"Socket {idx} timed out")
        except OSError as e:
            print(f"Socket {idx} error {e}")
            
    connections.clear()

t4 = time.perf_counter_ns()

print(f"Receive matches we found {recv_match} out of {COUNT} connections")
print(f"Avg time to open a connection is {(t1-t0)/COUNT/1000:.1f} µs per connection")
print(f"Avg time to send a message is {(t2-t1)/COUNT/1000:.1f} µs per connection")
print(f"Avg time to recv a message is {(t3-t2)/COUNT/1000:.1f} µs per connection")
print(f"Avg time to close a connection is {(t4-t3)/COUNT/1000:.1f} µs per connection")


# Receive matches we found 1000 out of 1000 connections
# Avg time to open a connection is 152.8 µs per connection
# Avg time to send a message is 1.6 µs per connection
# Avg time to recv a message is 236.1 µs per connection

# Receive matches we found 100 out of 100 connections
# Avg time to open a connection is 101.1 µs per connection
# Avg time to send a message is 2.4 µs per connection
# Avg time to recv a message is 28.6 µs per connection
# root@5655751a60a6:/work# 
