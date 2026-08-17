#ifndef ANIMATIONS_HPP
#define ANIMATIONS_HPP

#include "imgui.h"
#include <cmath>

class UIAnimation
{
public:
    static float Lerp(float a, float b, float t)
    {
        return a + (b - a) * t;
    }

    static ImVec4 LerpColor(const ImVec4& a, const ImVec4& b, float t)
    {
        return ImVec4(
            Lerp(a.x, b.x, t),
            Lerp(a.y, b.y, t),
            Lerp(a.z, b.z, t),
            Lerp(a.w, b.w, t)
        );
    }

    static float Pulse(float speed = 3.0f, float minVal = 0.6f, float maxVal = 1.0f)
    {
        float time = static_cast<float>(ImGui::GetTime());
        float sine = (std::sin(time * speed) + 1.0f) * 0.5f;
        return Lerp(minVal, maxVal, sine);
    }
};

#endif
