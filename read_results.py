import pandas as pd

# Load experimental results
df = pd.read_csv("iomt_performance_results.csv")

# Display complete results
print("\nIoMT Performance Evaluation Results")
print(df.to_string(index=False))

# Display selected performance metrics
print("\nThroughput Comparison:")
print(df[["algorithm", "throughput_mbps"]])

print("\nEnergy Consumption:")
print(df[["algorithm", "total_energy_mj"]])

print("\nExecution Time:")
print(df[["algorithm", "encryption_ms", "decryption_ms"]])
