# Huddle CTF - progress
Target: http://e33efbdb4da484bbf5569e78a1bbb569.playat.flagyard.com/
Flag: BHFlagY{}


## Stage 1 - privesc DONE
/api/invite -> token=b64("team=main&email=X&role=member"), sig=SHA256(secret||plaintext), secret len=16
/api/join leaks parsed object on bad sig (oracle). qs parser = last-wins.
Length extension append "&role=owner" -> role owner. Script: attack.py

## Stage 2 - file read DONE
ffmpeg 5.1 (Lavc59.37.100), input forced to mov/mp4 demuxer.
Server cmd (from /proc/self/cmdline):
  ffmpeg -y -loglevel error -enable_drefs 1 -use_absolute_path 1 -i /tmp/huddle/uploads/F0000000N -frames:v 1 /tmp/huddle/thumbs/<hex>.jpg
=> crafted MP4 with dref 'alis' absolute path + rawvideo pal8 + custom color table
=> 8 bitplane passes (palette maps index bit -> black/white) = lossless byte readback through JPEG.
PWD=/app, source /app/server.js, flag at /flag.txt
FLAG: BHFlagY{158c8cbed97031793c3db6b0}

## Instance 2 (bf2cde4a...) SOLVED
secret length = 22 (per-instance)
FLAG: BHFlagY{f7b94758091d3a511c845196e3f1fda3}
