# Source expectations recorded before compilation

| Function and source | Inputs to output | Expected behavior, branches and loops | Caller and expected vectors |
|---|---|---|---|
| `adjust_score`, worksheet.cpp 4–6 | int to int | Add five to a valid bounded sum. No branch or loop. | Called by lab_evaluate. 23 becomes 28. |
| `lab_sum`, worksheet.cpp 9–23 | Pointer to int collection and unsigned length to int | Reject null, length outside 1–8 and elements outside -100 through 100. Loop over at most eight elements. Return INT_MIN on rejection. | Called by lab_evaluate. [4,8,11] gives 23, eight 100s give 800, eight -100s give -800, 101 is rejected. |
| `lab_grade`, worksheet.cpp 25–36 | int to pointer to read-only text | Check sentinel, then 10 and 25 boundaries. No loop. | Called by main. At 9, 10, 24 and 25 expect START, PRACTICE, PRACTICE and READY. INT_MIN gives INVALID. |
| `lab_valid_tag`, worksheet.cpp 38–41 | Pointer to NUL-terminated text to bool | Short-circuit the null and prefix checks. Accept LAB followed by one ASCII digit and NUL. No loop. | Called by lab_evaluate. LAB0, LAB7 and LAB9 pass. Empty, short, lower-case and two-digit labels fail. |
| `lab_evaluate`, worksheet.cpp 43–52 | Collection, unsigned length and tag to int | Check tag, then sum, then add five for an accepted result. Propagate rejection. No loop in this function. | Called by main. [4,8,11] and LAB7 gives 28. BAD7 and a value of 101 give INT_MIN. |
| `main`, main.cpp 5–11 | No parameters to exit code | Evaluate a fixed collection and print the grade. Success exit 0 or rejection exit 1. No loop. | Program start. Expected text is `CLASSROOM WORKSHEET score=28 grade=CLASSROOM READY` followed by a newline. |

The source API assumes an accessible collection of the stated length and valid C strings for non-null caller arguments. It handles in-range training inputs and returns no external state. The analyzed executable is opened as static bytes. The separate worksheet-test executable checks the shared worksheet code.
