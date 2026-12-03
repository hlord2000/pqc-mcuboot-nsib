#!/usr/bin/env bash
# Source this file to activate the NCS v3.5.0-preview4 + toolchain 197d1ad490 environment.
# Usage: source scripts/ncs_env.sh

export NCS_TOOLCHAIN="/home/h/ncs/toolchains/197d1ad490"
export NCS_DIR="/home/h/ncs/ncs-v3.5.0-preview4"
export ZEPHYR_BASE="${NCS_DIR}/zephyr"
export ZEPHYR_TOOLCHAIN_VARIANT="zephyr/gnu"
export ZEPHYR_SDK_INSTALL_DIR="${NCS_TOOLCHAIN}/opt/zephyr-sdk"

export PATH="${NCS_TOOLCHAIN}/bin:${NCS_TOOLCHAIN}/usr/bin:${NCS_TOOLCHAIN}/usr/local/bin:${NCS_TOOLCHAIN}/opt/bin:${NCS_TOOLCHAIN}/opt/nanopb/generator-bin:${NCS_TOOLCHAIN}/nrfutil/bin:${NCS_TOOLCHAIN}/opt/zephyr-sdk/gnu/arm-zephyr-eabi/bin:${NCS_TOOLCHAIN}/opt/zephyr-sdk/gnu/riscv64-zephyr-elf/bin:${PATH}"
export LD_LIBRARY_PATH="${NCS_TOOLCHAIN}/lib:${NCS_TOOLCHAIN}/lib/x86_64-linux-gnu:${NCS_TOOLCHAIN}/usr/local/lib${LD_LIBRARY_PATH:+:${LD_LIBRARY_PATH}}"
export GIT_EXEC_PATH="${NCS_TOOLCHAIN}/usr/local/libexec/git-core"
export GIT_TEMPLATE_DIR="${NCS_TOOLCHAIN}/usr/local/share/git-core/templates"
export PYTHONHOME="${NCS_TOOLCHAIN}/usr/local"
export PYTHONPATH="${NCS_TOOLCHAIN}/usr/local/lib/python3.12:${NCS_TOOLCHAIN}/usr/local/lib/python3.12/site-packages"
export NRFUTIL_HOME="${NCS_TOOLCHAIN}/nrfutil/home"

# Default HIL target board
export HIL_BOARD="nrf54l15dk/nrf54l15/cpuapp"
export HIL_SNR="1057720622"
export HIL_VCOM0="/dev/ttyACM0"
export HIL_VCOM1="/dev/ttyACM1"
