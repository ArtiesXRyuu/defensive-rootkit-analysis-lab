rule lab_marker_single {
 strings:
  $marker = "LAB_TRAINING_AMBER"
 condition:
  $marker
}
