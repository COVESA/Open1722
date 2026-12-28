#!/bin/bash
set -ev

# Run benchmark without inlining
rm -rf build
mkdir build
cd build
cmake .. -DCMAKE_BUILD_TYPE=Release -DOPEN1722_PERF_FORCE_INLINE=OFF
make perf-acf
./perf/perf-acf

cd ..

# Run benchmark with inlining
rm -rf build
mkdir build
cd build
cmake .. -DCMAKE_BUILD_TYPE=Release -DOPEN1722_PERF_FORCE_INLINE=ON
make perf-acf
./perf/perf-acf
