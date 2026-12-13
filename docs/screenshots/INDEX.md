# Screenshots: Dynatrace Incident Detective (in order)

All data is fake. Name, email, tenant ID and account ID are blurred or cropped.

## Part A: Fake incident data arrives and is analysed (DQL in Notebooks)
| 01 | d01_logs_arrive_by_service | Logs per service and level for the run |
| 02 | d02_release_markers_deploy_and_rollback | Deploy v2.3.1 and rollback v2.3.0 markers |
| 03 | d03_notebook_error_reasons | Error reasons: payment gateway timeout, DB pool exhausted |
| 04 | d04_phase_availability_table | Availability per phase: normal 100.00, incident 70.27, recovery 99.50 |
| 05 | d05_availability_over_time | Availability and failures over time |
| 06 | d06_payment_latency_p50_p95 | Payment p50 and p95 latency spike |
| 07 | d07_slowest_requests | The slowest requests, all on v2.3.1 |
| 08 | d08_availability_vs_target | Availability against the 99.5% target |

## Part B: Dashboard
| 09 | d09_dashboard_tile_editing | Turning a query into a dashboard tile |
| 10 | d10_dashboard_checkout_reliability | Finished "Checkout reliability" dashboard |

## Part C: Privacy: masking fake emails in OpenPipeline
| 11 | d11_fake_emails_found_in_logs | 96 log lines contain an email |
| 12 | d12_masking_preview_replacepattern | Preview of the masking rule |
| 13 | d13_masking_verified | Preview result: 96 masked, 0 still containing an email |
| 14 | d14_openpipeline_settings | OpenPipeline settings |
| 15 | d15_pipeline_processor_mask_fake_email | `mask-fake-email` processor |
| 16 | d16_pipeline_two_processors | Pipeline with two processors |
| 17 | d17_pipelines_list | Pipeline saved in the Logs pipelines list |
| 18 | d18_live_logs_masked_proof | Old run keeps 96 raw emails; new run has 0 raw emails |

## Part D: Alerting and problem lifecycle
| 19 | d19_live_availability_chart | Live run: availability dips during the incident |
| 20 | d20_new_alert_query | New custom alert: availability query |
| 21 | d21_alert_threshold_99_5 | Static threshold: alert if below 99.5 |
| 22 | d22_alert_title_and_event | Alert title and event template |
| 23 | d23_alert_monitoring_ok | Alert monitoring, health OK |
| 24 | d24_alert_alerting | Alert state: Alerting |
| 25 | d25_problem_opened | Problem opened automatically |
| 26 | d26_problem_details | Problem details |
| 27 | d27_alert_back_to_ok | Alert back to Monitoring after recovery |
| 28 | d28_problem_closed | Problem closed |
