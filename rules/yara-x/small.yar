rule lab_marker_small {
 strings:
  $small = "LAB_TRAINING_SIZE"
 condition:
  $small and filesize <= 100
}
