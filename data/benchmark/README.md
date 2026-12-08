# UNSW-NB15 benchmark files

Training data source: the UNSW-NB15 dataset, created in the UNSW Canberra Cyber Range Lab. The UNSW research page grants free use for academic research and asks users to cite the dataset papers. Commercial use requires agreement from the authors.

Official dataset page and terms: <https://research.unsw.edu.au/projects/unsw-nb15-dataset>.

For reproducibility, these project files were downloaded from a third-party Hugging Face mirror pinned to commit `6f5f54594dfc80c84264aec4c7cc3d9b162f1e2f`. Checksum verification confirms the downloaded bytes match the published checksums for that mirror. The mirror's checksums do not independently authenticate the files with UNSW; use the official dataset page for provenance and terms.

Pinned mirror files:

- Training: <https://huggingface.co/datasets/Mouwiya/UNSW-NB15-small/resolve/6f5f54594dfc80c84264aec4c7cc3d9b162f1e2f/UNSW_NB15_training-set.csv?download=true>
  - SHA-256: `bec7dd5ec88dc2a0ccc7a07879d338395ed7421750f675fd0339e07dfe0648fa`
- Testing: <https://huggingface.co/datasets/Mouwiya/UNSW-NB15-small/resolve/6f5f54594dfc80c84264aec4c7cc3d9b162f1e2f/UNSW_NB15_testing-set.csv?download=true>
  - SHA-256: `734fe6642edf758f7c94d7d9149426b49d202fe8e7bf0bef47392489c3c0a559`

The official partitions contain numeric flow statistics, protocol/service/state categories, and the binary `label` target (0 benign, 1 attack). The model trainer requires the `dur`, `proto`, `service`, `state`, `spkts`, `dpkts`, `sbytes`, `dbytes`, `rate`, `sttl`, `dttl`, `sload`, `dload`, and `label` columns. The complete downloaded CSVs are excluded from source archives by the project `.gitignore`; retrieve them from the pinned links if retraining is needed.

Citation: N. Moustafa and J. Slay, “UNSW-NB15: A comprehensive data set for network intrusion detection systems,” *Military Communications and Information Systems Conference (MilCIS)*, 2015, doi:10.1109/MilCIS.2015.7348942.
