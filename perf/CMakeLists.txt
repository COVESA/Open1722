#
# Copyright (c) 2026, COVESA
#
# Redistribution and use in source and binary forms, with or without
# modification, are permitted provided that the following conditions are met:
#
#    # Redistributions of source code must retain the above copyright notice,
#      this list of conditions and the following disclaimer.
#    # Redistributions in binary form must reproduce the above copyright
#      notice, this list of conditions and the following disclaimer in the
#      documentation and/or other materials provided with the distribution.
#    # Neither the name of COVESA nor the names of its contributors may be
#      used to endorse or promote products derived from this software without
#      specific prior written permission.
#
# THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
# AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
# IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
# DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE
# FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
# DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
# SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
# CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
# OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
# OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
#
# SPDX-License-Identifier: BSD-3-Clause
#

add_executable(perf-acf perf-acf.c)
target_include_directories(perf-acf PRIVATE ${PROJECT_SOURCE_DIR}/include)
target_compile_options(perf-acf PRIVATE
    $<$<C_COMPILER_ID:GNU,Clang>:-Wall -Wextra>
)

# With many formats in one translation unit, the compiler's inlining budget is
# exhausted and the field accessors end up as out-of-line calls. Forcing
# inlining measures the accessors themselves instead of that heuristic.
option(OPEN1722_PERF_FORCE_INLINE "Force inlining of Open1722 accessors in perf-acf" ON)
if (OPEN1722_PERF_FORCE_INLINE AND CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_definitions(perf-acf PRIVATE
        "OPEN1722_INLINE=static inline __attribute__((always_inline))"
        PERF_ACF_FORCE_INLINE=1)
endif()
