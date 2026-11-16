# NVIDIA tools

`POST /ekb/key` creates NVIDIA Jetson EKBs with NVIDIA's `gen_ekb.py`
(BSD-2-Clause, keep its copyright notice if committed). Copy the `gen_ekb` directory from the
Jetson Linux OP-TEE sources of the release the EKB is for here, so that
`nvidia/gen_ekb/gen_ekb.py` exists before building the image:

1. Extract `public_sources.tbz2` of the Jetson Linux release.
2. Extract `Linux_for_Tegra/source/nvidia-jetson-optee-source.tbz2` from it.
3. Copy `optee/samples/hwkey-agent/host/tool/gen_ekb/` to `nvidia/gen_ekb/`.

Check that the keys passed to `gen_ekb.py` by `src/ekb.py` (`CHIPS`) still
match the T234 example in `gen_ekb/example.sh` of that release.
