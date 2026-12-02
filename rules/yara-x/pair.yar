rule lab_marker_pair {
 strings:
  $bridge = "LAB_TRAINING_BRIDGE"
  $river = "LAB_TRAINING_RIVER"
 condition:
  $bridge and $river
}
