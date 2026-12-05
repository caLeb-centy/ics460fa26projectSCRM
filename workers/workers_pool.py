from queue import Queue



WORKERS = [
    "firewall-worker-1",
    "firewall-worker-2",
    "firewall-worker-3",
    "firewall-worker-4"
]




worker_queue = Queue()

for worker in WORKERS:
    worker_queue.put(worker)

def get_worker():
    worker = worker_queue.get()
    print(f"got worker: {worker}")
    return worker

def put_worker(worker):
    print(f"put worker: {worker}")
    worker_queue.put(worker)

if __name__ == "__main__":
    worker1 = get_worker()
    worker2 = get_worker()
    worker3 = get_worker()
    worker4 = get_worker()

    print("\nWorkers currently checked out:")
    print(worker1)
    print(worker2)
    print(worker3)
    print(worker4)

    put_worker(worker1)
    put_worker(worker2)
    put_worker(worker3)
    put_worker(worker4)