# The demo at the top of the README

`demo.gif` is one unedited run of `demo.sh` against a real nginx 1.30.6 on OpenSSL 3.6.5 (Kali Linux), recorded with
asciinema and rendered with agg. The server's curves are pinned to classical ones, which is one of the usual
reasons a server isn't post-quantum even on a library that has ML-KEM.

Every command in it runs for real. The output is shortened only by the `head` and `grep` you can see in the
commands. `unbuffer` (from expect) gives piped commands a terminal so they keep their colours, and `expect` types
the `yes` that `fix --apply` asks for. The only change to the recording: its first output is moved to time 0, so
the GIF doesn't open on an empty frame.

To run it yourself, on a throwaway Linux machine or VM (the scripts write to `/etc/nginx` and `/etc/hosts`):

```
./setup.sh                                   # nginx on 127.0.0.1:443 as shop.lab.test, classical curves only
./demo.sh                                    # detect, diagnose, fix, verify
./reset.sh                                   # back to the classical config, to run it again
asciinema rec -i 2 -c ./demo.sh demo.cast    # record it (110×46 terminal)
python3 -c 'import json,sys; l=open("demo.cast").read().splitlines(); e=[json.loads(x) for x in l[1:]]; t=e[0][0]; print(l[0]); [print(json.dumps([max(0,x[0]-t)]+x[1:])) for x in e]' > demo0.cast
agg --theme monokai --font-size 15 --idle-time-limit 3 --last-frame-duration 6 --fps-cap 15 demo0.cast demo.gif
./cleanup.sh                                 # remove the site, the certificate and the hosts entry
```
