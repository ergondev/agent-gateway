Three seconds of a 440 Hz sine, 16 kHz mono, from ffmpeg:

    ffmpeg -f lavfi -i sine=frequency=440:duration=3:sample_rate=16000 -ac 1 \
        -map_metadata -1 -fflags +bitexact -flags:a +bitexact <codec options> tone.<ext>

The tests change the duration in the headers of these files, and leave the audio as it is.

`tone_default.aac` and `tone_default.m4a` are one second of a 440 Hz sine (16 kHz mono) encoded with
default FFmpeg AAC settings (without `+bitexact`) so the byte-aligned `Lavc` `ID_FIL` encoder tag is
exercised.
