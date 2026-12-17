(in-package #:cl-pnet/tests)

;;; Backend-internal tests.
;;;
;;; CL-PNET-SUITE holds the facade contract: what a caller of CL-PNET can
;;; observe, on every backend.  A watcher's interest bits, the per-thread loop
;;; tables and the closure queue are the libev adapter's own bookkeeping, not
;;; facade behaviour, so they live in this suite, loaded only when the libev
;;; backend is the one compiled in.

(def-suite cl-pnet-backend-libev
  :description "Internals of the libev backend adapter")

(in-suite cl-pnet-backend-libev)

(test libev-empty-write-queue-drops-writable-interest
  "A writable watcher with nothing queued goes back to reading only.

The same fault the puma backend had: the send-error and empty-queue paths
returned with EV_WRITE still armed, so libev returned from every wait at
once while the socket merely waited for a reply."
  (let* ((observed nil)
         (listener (cl-pnet:make-tcp-listener "127.0.0.1" 0))
         (client (cl-pnet:make-tcp-connection
                  "127.0.0.1" (cl-pnet:listener-bound-port listener)
                  :on-connect
                  (lambda (connection)
                    (let* ((handle (cl-pnet::connection-handle connection))
                           (fd (cl-pnet::ev-handle-fd handle))
                           (watcher (cl-pnet::ev-handle-io handle)))
                      (labels ((writable-p ()
                                 (logtest
                                  cl-plibev:+ev-write+
                                  (cffi:mem-ref watcher :unsigned-int 44))))
                        ;; Arm writing the way a queued send does.
                        (cl-plibev:ev-io-stop (cl-pnet::ensure-ev-loop) watcher)
                        (cl-plibev:ev-io-set
                         watcher fd (logior cl-plibev:+ev-read+
                                            cl-plibev:+ev-write+))
                        (cl-pnet::%start-io watcher)
                        (let ((before (writable-p)))
                          (cl-pnet::try-flush-write-queue fd watcher)
                          (setf observed (list :before before
                                               :after (writable-p))))))
                    (cl-pnet:event-loop-stop)))))
    (unwind-protect
         (progn
           (cl-pnet:event-loop-run)
           (is (eq t (getf observed :before))
               "the writable interest was not registered")
           (is (null (getf observed :after))
               "an empty write queue stayed registered for writing"))
      (cl-pnet:close-connection client)
      (cl-pnet:close-listener listener)
      (cl-pnet:drain-close-callbacks))))

(test request-stop-from-elsewhere-does-not-reenter-the-running-lock
  "A per-thread stop must not look a key up in the table it is walking.

request-stop-from-elsewhere used CHT-MAPHASH over the running-loop table and
called CHT-GETHASH on that same table inside the callback. CHT-MAPHASH holds
the shard's non-recursive lock while it calls back, so the second lookup waits
for a lock the same thread already holds: a stop from any thread that is not a
worker deadlocks instead of shutting the workers down.

The running and request tables are replaced with private ones for the
duration, and the global variables restored afterwards, so a regression leaves
its stuck thread holding a table nobody else uses rather than the process's
real loop state."
  (let* ((running (cl-cht:make-cht :test 'eq :size 64 :mode :auto))
         (requested (cl-cht:make-cht :test 'eq :size 64 :mode :auto))
         (saved-running cl-pnet::*ev-loop-running-table*)
         (saved-requested cl-pnet::*ev-stop-requested-table*)
         (saved-per-thread cl-pnet::*per-thread-loops-p*)
         (done nil))
    (setf cl-pnet::*per-thread-loops-p* t
          cl-pnet::*ev-loop-running-table* running
          cl-pnet::*ev-stop-requested-table* requested)
    (unwind-protect
         (progn
           (setf (cl-cht:cht-gethash (bt:current-thread) running) t)
           (setf done
                 (bt:make-thread
                  (lambda ()
                    (let ((cl-pnet::*per-thread-loops-p* t))
                      (cl-pnet::request-stop-from-elsewhere)))
                  :name "stop-from-elsewhere"))
           ;; JOIN-THREAD in this bordeaux-threads has no timeout, so poll
           ;; instead: a regression must fail the check, not wedge the run.
           (loop repeat 300
                 while (bt:thread-alive-p done)
                 do (sleep 0.01))
           (is (not (bt:thread-alive-p done))
               "request-stop-from-elsewhere deadlocked on its own shard lock")
           (when (not (bt:thread-alive-p done))
             (bt:join-thread done)))
      (setf cl-pnet::*ev-loop-running-table* saved-running
            cl-pnet::*ev-stop-requested-table* saved-requested
            cl-pnet::*per-thread-loops-p* saved-per-thread))))

(test a-close-for-a-foreign-loop-is-queued-on-that-loop
  "A close whose watcher belongs to another loop must be queued for that loop.

On libev the watcher's stop and free are only safe on its own loop's thread.
With per-thread loops, the decision used to be made from the caller's own key:
a caller whose key had no running loop - the main thread during shutdown, say -
ran the close immediately, and a caller whose own loop was running ran it on
the wrong loop just as directly. Both are an off-loop ev_io_stop.

This pins the decision at the level the queue understands: a close for an
owner that is running elsewhere is queued under the owner's key, and only that
owner's delivery runs it."
  (let* ((owner (bt:make-thread (lambda () nil) :name "pretend-loop-owner"))
         (queues (cl-cht:make-cht :test 'eq :size 64 :mode :auto))
         (outstanding (cl-cht:make-cht :test 'eq :size 64 :mode :auto))
         (running (cl-cht:make-cht :test 'eq :size 64 :mode :auto))
         (loops (cl-cht:make-cht :test 'eq :size 64 :mode :auto))
         (stop-async (cl-cht:make-cht :test 'eq :size 64 :mode :auto))
         (saved-queues cl-pnet::*ev-close-queues*)
         (saved-outstanding cl-pnet::*ev-close-outstanding-table*)
         (saved-running cl-pnet::*ev-loop-running-table*)
         (saved-loops cl-pnet::*ev-loops*)
         (saved-stop-async cl-pnet::*ev-stop-async-table*)
         (saved-per-thread cl-pnet::*per-thread-loops-p*)
         (ran nil))
    (bt:join-thread owner)
    (setf cl-pnet::*per-thread-loops-p* t
          cl-pnet::*ev-close-queues* queues
          cl-pnet::*ev-close-outstanding-table* outstanding
          cl-pnet::*ev-loop-running-table* running
          cl-pnet::*ev-loops* loops
          cl-pnet::*ev-stop-async-table* stop-async
          (cl-cht:cht-gethash owner running) t)
    (unwind-protect
         (progn
           (cl-pnet::enqueue-ev-close (lambda () (setf ran t)) owner)
           (is (not ran)
               "a close for another loop ran on the caller's thread")
           (is (= 1 (cl-pnet::with-ev-key (owner)
                        (cl-pnet::ev-close-outstanding)))
               "the close was not queued on the owner's loop")
           (cl-pnet::with-ev-key (owner)
             (cl-pnet::deliver-ev-closes))
           (is (not (null ran))
               "the owner's delivery did not run the queued close")
           (is (zerop (cl-pnet::with-ev-key (owner)
                         (cl-pnet::ev-close-outstanding)))
               "the owner's outstanding count was not cleared"))
      (setf cl-pnet::*ev-close-queues* saved-queues
            cl-pnet::*ev-close-outstanding-table* saved-outstanding
            cl-pnet::*ev-loop-running-table* saved-running
            cl-pnet::*ev-loops* saved-loops
            cl-pnet::*ev-stop-async-table* saved-stop-async
            cl-pnet::*per-thread-loops-p* saved-per-thread))))
