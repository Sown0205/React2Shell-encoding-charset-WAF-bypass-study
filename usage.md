# Quick usage commands on this project

## Summary

This project is a an empirical study of the React2Shell vulnerability (CVE-2025-55182) attack chain possibility across different charset encoding. This includes UTF-8, Latin1, UTF-16LE, Base64, UTF-16BE, Shift_JIS, ISO-2022-JP and GB18030, all are tested under same circumstances.

## Project structure

```txt
vulnerability-chain-study
 ┣ figures                                            // Figures supported the research paper
 ┃ ┣ fig01_attack_overview.svg
 ┃ ┣ fig02_flight_deser_chain.svg
 ┃ ┣ fig04_lab_topology.svg
 ┃ ┣ fig05-docker-compose-config.png
 ┃ ┣ fig09.png
 ┃ ┣ fig10.png
 ┃ ┣ fig11_encoding_results_heatmap.svg
 ┃ ┣ fig12.png
 ┃ ┣ fig13_anomaly_score_chart.svg
 ┃ ┣ fig14.png
 ┃ ┣ fig15.png
 ┃ ┣ fig16_utf8_vs_utf16le_hex.svg
 ┃ ┣ fig17.png
 ┃ ┣ fig18_crs_transform_pipeline.svg
 ┃ ┣ fig19.png
 ┃ ┣ fig20.png
 ┃ ┣ fig21_utf16le_vs_utf16be.svg
 ┃ ┣ fig22.png
 ┃ ┣ fig23_bypass_classification.svg
 ┃ ┣ fig24_two_layer_crs_defense.svg
 ┃ ┣ fig26_prior_work_positioning.svg
 ┃ ┣ fig6-docker-ps-output.png
 ┃ ┣ fig7-crs-rule-exclusion-config.png
 ┃ ┗ fig8-hex-comparisons.png
 ┣ proxy                                              // Nginx proxy configuration
 ┃ ┗ nginx.conf
 ┣ scripts                                            // Script test kit 
 ┃ ┣ test_base64.py
 ┃ ┣ test_base64_direct.py
 ┃ ┣ test_base64_via_docker.py
 ┃ ┣ test_charsets.py
 ┃ ┣ test_lab.py
 ┃ ┗ test_utf16be.py
 ┣ test-server                                        // Vulnerable Next.js server (v16.0.6)
 ┃ ┣ app
 ┃ ┃ ┣ layout.js
 ┃ ┃ ┗ page.js
 ┃ ┣ Dockerfile
 ┃ ┣ next.config.js
 ┃ ┗ package.json
 ┣ waf                                                // ModSecurity CRS WAF config (simulates real WAF like AWS WAF)
 ┃ ┗ exclusions.conf
 ┣ docker-compose.yml                                 // Docker compose launch script
 ┣ README.md                                          // The research paper
 ┗ usage.md                                           // This file
```

## To lauch the lab

Very simple, just make sure Docker and Docker Compose are installed first on your machine, then run

```docker
docker compose up --build -d
```

To test out the lab, use the `/script/*.py` test kit to test out different aspects (charsets encodings, WAF bypass RCE possibility, compare encodings outputs, etc.)

## Author

Research paper and lab conducted by author Sown0205 (Spryzen). You can clone this repo and run the labs on learning purposes, but do not take credits or usage on the research paper without proper permission from the author