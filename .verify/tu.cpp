#include "Deep2Engine.hpp"
int main(){ Deep2Engine e; auto s=e.GetTensorResidencySnapshot(); return (int)(s.f32Budget+s.encodedBudget)>>32; }
