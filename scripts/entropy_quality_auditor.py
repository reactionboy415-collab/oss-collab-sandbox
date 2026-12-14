import argparse
import json
import math
import os
import sys
import time
from typing import Any, Dict, List, Tuple

# Constants for the auditor
ENTROPY_AVAIL_PATH = "/proc/sys/kernel/random/entropy_avail"
URANDOM_PATH = "/dev/urandom"
RANDOM_PATH = "/dev/random"
DEFAULT_THRESHOLD = 256  # bits
SAMPLE_SIZE_BYTES = 1024 * 1024  # 1MB for statistical testing
BLOCK_SIZE_BITS = 128


class EntropyAuditor:
    """
    Performs diagnostic audits on system entropy levels and randomness quality.
    """

    def __init__(self, threshold: int = DEFAULT_THRESHOLD):
        self.threshold = threshold

    def get_current_entropy(self) -> int:
        """
        Reads the current available entropy from the kernel.
        """
        if not os.path.exists(ENTROPY_AVAIL_PATH):
            # Fallback or error for non-Linux environments
            return -1

        try:
            with open(ENTROPY_AVAIL_PATH, "r") as f:
                return int(f.read().strip())
        except (IOError, ValueError):
            return -1

    def run_monobit_test(self, data: bytes) -> Dict[str, Any]:
        """
        Performs the Frequency (Monobit) Test.
        The focus is on the proportion of zeros and ones for the entire sequence.
        """
        n = len(data) * 8
        ones = sum(bin(byte).count("1") for byte in data)
        zeros = n - ones
        s_obs = abs(ones - zeros) / math.sqrt(n)
        p_value = math.erfc(s_obs / math.sqrt(2))

        return {
            "ones": ones,
            "zeros": zeros,
            "p_value": p_value,
            "passed": p_value >= 0.01
        }

    def run_block_frequency_test(self, data: bytes, block_size: int = BLOCK_SIZE_BITS) -> Dict[str, Any]:
        """
        Performs the Frequency Test within a Block.
        Determines whether the frequency of ones in an M-bit block is approximately M/2.
        """
        # Convert bytes to bit string
        bit_string = "".join(f"{byte:08b}" for byte in data)
        n = len(bit_string)
        num_blocks = n // block_size
        
        if num_blocks == 0:
            return {"error": "Data too small for block size", "passed": False}

        chi_sq = 0.0
        for i in range(num_blocks):
            block = bit_string[i * block_size : (i + 1) * block_size]
            proportion = block.count("1") / block_size
            chi_sq += (proportion - 0.5) ** 2

        chi_sq_obs = 4 * block_size * chi_sq
        # Using upper incomplete gamma function approximation for p-value
        # for 1 degree of freedom per block is complex, usually treated as chi-square distribution
        # Here we use a simplified p-value approach for diagnostic purposes
        p_value = math.erfc(math.sqrt(chi_sq_obs) / math.sqrt(2)) # Simplified proxy

        return {
            "num_blocks": num_blocks,
            "block_size": block_size,
            "chi_sq_obs": chi_sq_obs,
            "p_value": p_value,
            "passed": p_value >= 0.01
        }

    def audit_recovery_rate(self, duration_sec: float = 2.0) -> Dict[str, Any]:
        """
        Measures how the entropy pool behaves under load and its recovery.
        Note: Modern Linux kernels (5.6+) treat /dev/random and /dev/urandom similarly,
        but observing entropy_avail is still useful for legacy support and specific CSPs.
        """
        start_entropy = self.get_current_entropy()
        
        # Simulate load
        try:
            with open(URANDOM_PATH, "rb") as f:
                _ = f.read(1024 * 512)
        except IOError:
            pass

        mid_entropy = self.get_current_entropy()
        time.sleep(duration_sec)
        end_entropy = self.get_current_entropy()

        return {
            "start_level": start_entropy,
            "post_load_level": mid_entropy,
            "recovery_level": end_entropy,
            "diff": end_entropy - mid_entropy
        }

    def perform_full_audit(self) -> Dict[str, Any]:
        """
        Executes all diagnostic functions and returns a consolidated report.
        """
        current_entropy = self.get_current_entropy()
        
        # Collect sample for statistical tests
        try:
            with open(URANDOM_PATH, "rb") as f:
                sample_data = f.read(SAMPLE_SIZE_BYTES)
        except IOError as e:
            return {"error": f"Failed to read {URANDOM_PATH}: {str(e)}"}

        stats_monobit = self.run_monobit_test(sample_data)
        stats_block = self.run_block_frequency_test(sample_data)
        recovery = self.audit_recovery_rate()

        status = "HEALTHY" if (current_entropy >= self.threshold and 
                               stats_monobit["passed"] and 
                               stats_block["passed"]) else "UNHEALTHY"

        return {
            "timestamp": time.time(),
            "status": status,
            "entropy_pool": {
                "current_bits": current_entropy,
                "threshold": self.threshold,
                "sufficient": current_entropy >= self.threshold
            },
            "recovery_analysis": recovery,
            "statistical_tests": {
                "monobit": stats_monobit,
                "block_frequency": stats_block
            }
        }


def main():
    parser = argparse.ArgumentParser(description="Environment Entropy & Randomness Quality Auditor")
    parser.add_argument("--threshold", type=int, default=DEFAULT_THRESHOLD, help="Minimum entropy bits threshold")
    parser.add_argument("--json-output", action="store_true", help="Output result in JSON format")
    args = parser.parse_args()

    auditor = EntropyAuditor(threshold=args.threshold)
    results = auditor.perform_full_audit()

    if args.json_output:
        print(json.dumps(results, indent=2))
    else:
        print("--- Entropy Quality Audit ---")
        print(f"Status: {results.get('status', 'ERROR')}")
        print(f"Current Entropy: {results['entropy_pool']['current_bits']} bits")
        print(f"Monobit Test: {'PASS' if results['statistical_tests']['monobit']['passed'] else 'FAIL'}")
        print(f"Block Frequency Test: {'PASS' if results['statistical_tests']['block_frequency']['passed'] else 'FAIL'}")
        
        if results['status'] != "HEALTHY":
            sys.exit(1)


if __name__ == "__main__":
    main()
